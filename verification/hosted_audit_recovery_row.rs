//! Select and decode the audit row from recovered storage.
    use super::hosted_append_intent_address;
    use vstd::prelude::*;

    verus! {
    /// Decode the exact recovered row chosen by the audit address and overlay.
    fn decode_recovered_audit_row<L,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,checkpoint:L,decode:Decode,root_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where L:FnOnce(&[u8])->Result<Option<Vec<u8>>,u8>, Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|address:&[u8]| #[trigger] checkpoint.requires((address,)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let physical = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered != Some(requested) { out == Err(root_error) }
            else {
                match overlay.value_at(physical) {
                    Some(None) => out == Ok(None),
                    Some(Some(stored)) => exists|bytes:Vec<u8>,decoded:Result<R,u8>| bytes@ == stored@
                        && #[trigger] decode.ensures((&bytes,),decoded)
                        && out == match decoded { Ok(row) => Ok(Some(row)), Err(error) => Err(error) },
                    None => exists|address:&[u8],observed:Result<Option<Vec<u8>>,u8>|
                        address@ == physical && #[trigger] checkpoint.ensures((address,),observed)
                        && match observed {
                            Err(error) => out == Err(error),
                            Ok(None) => out == Ok(None),
                            Ok(Some(bytes)) => match out {
                                Ok(Some(row)) => decode.ensures((&bytes,),Ok(row)),
                                Err(error) => decode.ensures((&bytes,),Err(error)),
                                Ok(None) => false,
                            },
                        },
                }
            }
        }),
    {
        let (scope,encoded) = hosted_append_intent_address(namespace,key);
        let address = crate::encoding::composite(scope.as_bytes(),encoded.as_str().as_bytes());
        let ghost physical = address@;
        let read = |key:&Vec<u8>| -> (result:Option<Result<Option<Vec<u8>>,u8>>)
            requires key@ == physical,
            ensures result matches Some(observed) && match overlay.value_at(physical) {
                None => exists|at:&[u8]| at@ == physical && #[trigger] checkpoint.ensures((at,),observed),
                Some(None) => observed == Ok(None),
                Some(Some(value)) => observed matches Ok(Some(bytes)) && bytes@ == value@,
            },
        {
            Some(crate::related_selection::read_projected(overlay,key.as_slice(),checkpoint))
        };
        let opened = crate::hot_lookup::at_root(recovered,Some(requested),&address,read).ok_or(root_error)?;
        proof {
            if overlay.value_at(physical).is_none() {
                let at = choose|at:&[u8]| at@ == physical && #[trigger] checkpoint.ensures((at,),opened);
                assert(checkpoint.ensures((at,),opened));
            }
        }
        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)
    }

    pub(crate) open spec fn selected_overlay_decode<R,D:FnOnce(&Vec<u8>)->Result<R,u8>>(
        overlay:&crate::overlay::OverlayMap,address:Seq<u8>,decode:D,intent:R,
    ) -> bool {
        match overlay.value_at(address) {
            None => true,
            Some(None) => false,
            Some(Some(stored)) => exists|bytes:Vec<u8>| #[trigger] decode.ensures((&bytes,),Ok(intent))
                && bytes@ == stored@,
        }
    }

    /// Route the recovered audit address through native checkpoint descent and resolve its exact slot.
    pub(crate) fn decode_checkpoint_intent<S,Read,Resolve,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load:Read,
        resolve:Resolve,decode:Decode,root_error:u8,lookup_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            Resolve:FnOnce(&crate::checkpoint_value::ValueSlot)->Result<Vec<u8>,u8>,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load.requires((s,id)),
            forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] resolve.requires((slot,)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (recovered != Some(requested) ==> out == Err(root_error))
            &&& (recovered == Some(requested) && overlay.value_at(address) == Some(None) ==> out == Ok(None))
            &&& (out == Ok(None) ==> !(overlay.value_at(address) matches Some(Some(_))))
            &&& (recovered == Some(requested) && overlay.value_at(address).is_none() && out is Ok ==> {
                if let Some(root) = tree {
                    match out {
                        Ok(None) => crate::checkpoint_descent::finished(state,root,address,load,Ok(None)),
                        Ok(Some(decoded)) => exists|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                            crate::checkpoint_descent::finished(state,root,address,load,Ok(Some(*slot)))
                            && #[trigger] resolve.ensures((slot,),Ok(bytes))
                            && decode.ensures((&bytes,),Ok(decoded)),
                        Err(_) => false,
                    }
                } else { out == Ok(None) }
            })
        }),
    {
        let checkpoint = |address:&[u8]| -> (result:Result<Option<Vec<u8>>,u8>)
            ensures result is Ok ==> if let Some(root) = tree {
                match result {
                    Ok(None) => crate::checkpoint_descent::finished(state,root,address@,load,Ok(None)),
                    Ok(Some(bytes)) => exists|slot:&crate::checkpoint_value::ValueSlot|
                        crate::checkpoint_descent::finished(state,root,address@,load,Ok(Some(*slot)))
                        && #[trigger] resolve.ensures((slot,),Ok(bytes)),
                    Err(_) => false,
                }
            } else { result == Ok(None) },
        {
            let lookup = |current:S,requested:Option<crate::ObjectId>,key:&[u8]|
                -> (out:Result<(S,Option<Slot>),u8>)
                ensures out matches Ok((_,slot)) ==> if let Some(root) = requested {
                    crate::checkpoint_descent::finished(current,root,key@,load,Ok(slot))
                } else { slot.is_none() },
            {
                match crate::checkpoint_descent::lookup_with_state(current,requested,key,load) {
                    Ok(found) => Ok(found),
                    Err(_) => Err(lookup_error),
                }
            };
            let resolve_slot = |_:S,slot:&Slot| -> (out:Result<Vec<u8>,u8>)
                ensures resolve.ensures((slot,),out),
            { resolve(slot) };
            let result = crate::related_selection::lookup_and_resolve(state,tree,address,lookup,resolve_slot);
            proof {
                if let Some(root) = tree {
                    if let Ok(Some(bytes)) = &result {
                        let (next,slot) = choose|next:S,slot:&Slot|
                            #[trigger] lookup.ensures((state,tree,address),Ok((next,Some(*slot))))
                            && #[trigger] resolve_slot.ensures((next,slot),Ok(*bytes));
                        assert(crate::checkpoint_descent::finished(state,root,address@,load,Ok(Some(*slot))));
                        assert(resolve.ensures((slot,),Ok(*bytes)));
                    } else if result == Ok(None) {
                        let next = choose|next:S| #[trigger] lookup.ensures((state,tree,address),Ok((next,None)));
                        assert(lookup.ensures((state,tree,address),Ok((next,None))));
                    }
                }
            }
            result
        };
        let out = decode_recovered_audit_row(namespace,key,requested,recovered,overlay,checkpoint,decode,root_error);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered == Some(requested) && overlay.value_at(address).is_none() && out is Ok {
                let (at,observed) = choose|at:&[u8],observed:Result<Option<Vec<u8>>,u8>|
                    at@ == address && #[trigger] checkpoint.ensures((at,),observed)
                    && match observed {
                        Err(error) => out == Err(error),
                        Ok(None) => out == Ok(None),
                        Ok(Some(bytes)) => match out {
                            Ok(Some(row)) => decode.ensures((&bytes,),Ok(row)),
                            Err(error) => decode.ensures((&bytes,),Err(error)),
                            Ok(None) => false,
                        },
                    };
                assert(checkpoint.ensures((at,),observed));
            }
        }
        out
    }

    type Slot = crate::checkpoint_value::ValueSlot;

    spec fn slot_bytes<L,C>(slot:&Slot,bytes:Vec<u8>,plain:crate::ObjectFormatVersion,
        chunked:crate::ObjectFormatVersion,load:L,chunk:C) -> bool
        where L:FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,u8>,
            C:FnOnce(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8>,
    {
        match *slot {
            Slot::Inline(data) => bytes@ == data@,
            Slot::Spilled{object,length} => exists|record:crate::ObjectRecord|
                #[trigger] load.ensures((object,),Ok(record)) &&
                if record.contents().1 == chunked.number() {
                    chunk.ensures((object,length,&record),Ok(bytes))
                } else {
                    crate::spill_record::valid_payload(&record,plain,length) && bytes@ == record.contents().2
                },
        }
    }

    /// Resolve every checkpoint value form with the production KV resolver before intent decoding.
    fn decode_checkpoint_value<S,Read,L,C,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load_page:Read,
        plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,load:L,chunk:C,
        decode:Decode,root_error:u8,lookup_error:u8,value_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,u8>,
            C:FnOnce(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8>,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id:crate::ObjectId,n:u64,r:&crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (recovered != Some(requested) ==> out == Err(root_error))
            &&& (recovered == Some(requested) && overlay.value_at(address) == Some(None) ==> out == Ok(None))
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) && overlay.value_at(address).is_none()
                ==> exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                    #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(intent))]
                    tree == Some(root)
                    && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                    && slot_bytes(slot,bytes,plain,chunked,load,chunk)
                    && decode.ensures((&bytes,),Ok(intent))))
        }),
    {
        let resolve = |slot:&Slot| -> (result:Result<Vec<u8>,u8>)
            ensures result matches Ok(bytes) ==> slot_bytes(slot,bytes,plain,chunked,load,chunk),
        {
            match crate::spill_record::resolve(slot,plain,chunked,load,chunk) {
                Ok(value) => Ok(value),
                Err(crate::spill_record::ResolveError::Source(error)) => Err(error),
                Err(crate::spill_record::ResolveError::Invalid(_)) => Err(value_error),
            }
        };
        let out = decode_checkpoint_intent(namespace,key,requested,recovered,overlay,state,tree,
            load_page,resolve,decode,root_error,lookup_error);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered == Some(requested) && overlay.value_at(address).is_none() {
                if let Ok(Some(intent)) = &out {
                    let root = tree.unwrap();
                    let (slot,bytes) = choose|slot:&Slot,bytes:Vec<u8>|
                        crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                        && #[trigger] resolve.ensures((slot,),Ok(bytes))
                        && decode.ensures((&bytes,),Ok(*intent));
                    assert(slot_bytes(slot,bytes,plain,chunked,load,chunk));
                }
            }
        }
        out
    }

    pub(crate) open spec fn chunked_intent_bytes<L>(wrapper:&crate::ObjectRecord,length:u64,maximum:u32,
        bytes:Vec<u8>,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord) -> bool
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
    {
        exists|file:crate::ObjectId,descriptor:crate::ObjectRecord,visit:crate::child_range::Visit,
            root:crate::ObjectRecord,depth:u32|
            #![trigger load.ensures((file,),Ok(Some(descriptor))), crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source)]
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && load.ensures((file,),Ok(Some(descriptor)))
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
            && load.ensures((visit.object,),Ok(Some(root)))
            && visit.base == 0 && visit.length == length
            && bytes@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source)
    }

    /// Reconstruct a chunked value through its checked wrapper and owning file.
    pub(crate) fn reconstruct_chunked_slot<L,B>(
        wrapper:&crate::ObjectRecord,length:u64,maximum:u32,file_version:crate::ObjectFormatVersion,
        load:L,read:B,reject:u8,source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Vec<u8>,u8>)
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
        requires forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
        ensures out matches Ok(bytes) ==> chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@),
    {
        if length == 0 { return Err(reject); }
        let retain_bytes = |bytes:&Vec<u8>| -> (out:Result<Vec<u8>,u8>)
            ensures out matches Ok(copy) && copy@ == bytes@,
        { Ok(bytes.clone()) };
        let decoded = super::spill_root::decode_loaded_spill(
            wrapper,length,maximum,file_version,load,read,retain_bytes,reject,source)?;
        let bytes = decoded.ok_or(reject)?;
        proof {
            let (file,descriptor,visit,root,depth,raw) = choose|file:crate::ObjectId,descriptor:crate::ObjectRecord,
                visit:crate::child_range::Visit,root:crate::ObjectRecord,depth:u32,raw:Vec<u8>|
                #![trigger load.ensures((file,),Ok(Some(descriptor))), retain_bytes.ensures((&raw,),Ok(bytes)), crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@)]
                crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
                && load.ensures((file,),Ok(Some(descriptor)))
                && descriptor.contents().3.len() == 1
                && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                && load.ensures((visit.object,),Ok(Some(root)))
                && visit.base == 0 && visit.length == length
                && retain_bytes.ensures((&raw,),Ok(bytes))
                && raw@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@);
            assert(bytes@ == raw@);
            assert(chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@));
        }
        Ok(bytes)
    }

    pub(crate) open spec fn checkpoint_spill_bytes<L>(
        slot:&Slot,bytes:Vec<u8>,plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,
        maximum:u32,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord,
    ) -> bool where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8> {
        match *slot {
            Slot::Inline(data) => bytes@ == data@,
            Slot::Spilled{object,length} => exists|wrapper:crate::ObjectRecord|
                #[trigger] load.ensures((object,),Ok(Some(wrapper)))
                && if wrapper.contents().1 == chunked.number() {
                    chunked_intent_bytes(&wrapper,length,maximum,bytes,load,source)
                } else {
                    crate::spill_record::valid_payload(&wrapper,plain,length) && bytes@ == wrapper.contents().2
                },
        }
    }

    /// Resolve the selected checkpoint slot all the way to the exact reconstructed decoder input.
    fn decode_checkpoint_with_spill<S,Read,L,B,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load_page:Read,
        plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,file_version:crate::ObjectFormatVersion,
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) && overlay.value_at(address).is_none()
                ==> exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                    #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(intent))]
                    tree == Some(root)
                    && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                    && decode.ensures((&bytes,),Ok(intent))
                    && checkpoint_spill_bytes(slot,bytes,plain,chunked,maximum,load,source@)
                    ))
        }),
    {
        let load_value = |id:crate::ObjectId| -> (result:Result<crate::ObjectRecord,u8>)
            ensures result matches Ok(record) ==> load.ensures((id,),Ok(Some(record))),
        { load(id)?.ok_or(errors.2) };
        let chunk = |_id:crate::ObjectId,length:u64,wrapper:&crate::ObjectRecord|
            -> (result:Result<Vec<u8>,u8>)
            ensures result matches Ok(bytes) ==> chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@),
        {
            reconstruct_chunked_slot(wrapper,length,maximum,file_version,load,read,errors.2,source)
        };
        let out = decode_checkpoint_value(namespace,key,requested,recovered,overlay,state,tree,load_page,
            plain,chunked,load_value,chunk,decode,errors.0,errors.1,errors.2);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if let Ok(Some(intent)) = &out {
                if recovered == Some(requested) && overlay.value_at(address).is_none() {
                    let (root,slot,bytes) = choose|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                        #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(*intent))]
                        tree == Some(root)
                        && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                        && slot_bytes(slot,bytes,plain,chunked,load_value,chunk)
                        && decode.ensures((&bytes,),Ok(*intent));
                    if let Slot::Spilled{object,length} = *slot {
                        let record = choose|r:crate::ObjectRecord| #[trigger] load_value.ensures((object,),Ok(r)) &&
                            if r.contents().1 == chunked.number() {
                                chunk.ensures((object,length,&r),Ok(bytes))
                            } else {
                                crate::spill_record::valid_payload(&r,plain,length) && bytes@ == r.contents().2
                            };
                        assert(load.ensures((object,),Ok(Some(record))));
                    }
                }
            }
        }
        out
    }

    pub(crate) open spec fn selected_checkpoint_decode<S,L,Read,D,R>(
        projection:&CapturedProjection,address:Seq<u8>,state:S,load_page:Read,
        versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord,decode:D,intent:R,
    ) -> bool
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            D:FnOnce(&Vec<u8>)->Result<R,u8>,
    {
        projection.overlay.value_at(address).is_none() ==>
            exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))),
                    decode.ensures((&bytes,),Ok(intent))]
                projection.tree == Some(root)
                && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                && checkpoint_spill_bytes(slot,bytes,versions.0,versions.1,maximum,load,source)
                && decode.ensures((&bytes,),Ok(intent))
    }

    pub(crate) type CapturedProjection = crate::memo_projection::Projection<()>;

    /// Read only the tree and overlay selected by the requesting owner's captured root.
    fn decode_captured_checkpoint<S,Graph,Read,L,B,Decode,R,Project,Empty>(
        namespace:&str,key:&str,owner:&u64,requested:crate::RootState,
        recovered:Option<crate::RootState>,graph:Graph,
        resolve:Project,empty:Empty,
        state:S,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where Graph:FnOnce(&u64,crate::RootState)->Result<(crate::header_graph::Graph,Option<crate::ObjectId>),u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires graph.requires((owner,requested)), empty.requires(()),
            forall|id:crate::ObjectId| #[trigger] resolve.requires((owner,id)),
            forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (recovered != Some(requested) ==> out == Err(errors.0))
            &&& (out matches Ok(Some(intent)) ==> exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,captured,projection)
                && selected_overlay_decode(&projection.overlay,address,decode,intent)
                && selected_checkpoint_decode(&projection,address,state,load_page,versions,maximum,load,source@,decode,intent))
        }),
    {
        let run = |_:&Vec<u8>| -> (result:Option<Result<Option<R>,u8>>)
            ensures result matches Some(Ok(Some(intent))) ==> exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,captured,projection)
                && ({
                    let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
                    &&& selected_overlay_decode(&projection.overlay,address,decode,intent)
                    &&& selected_checkpoint_decode(&projection,address,state,load_page,versions,maximum,load,source@,decode,intent)
                }),
        {
            let projection = match crate::memo_projection::read_root(owner,requested,graph,empty,resolve) {
                Ok((_graph,projection)) => projection,
                Err(error) => return Some(Err(error)),
            };
            Some(decode_checkpoint_with_spill(namespace,key,requested,Some(requested),&projection.overlay,
                state,projection.tree,load_page,versions.0,versions.1,versions.2,maximum,
                load,read,decode,errors,source))
        };
        let (scope,encoded) = hosted_append_intent_address(namespace,key);
        let address = crate::encoding::composite(scope.as_bytes(),encoded.as_str().as_bytes());
        crate::hot_lookup::at_root(recovered,Some(requested),&address,run).ok_or(errors.0)?
    }

    pub(crate) open spec fn audit_graph_selected<GraphRead,Project,Empty>(owner:&u64,requested:crate::RootState,
        graph_read:GraphRead,resolve:Project,empty:Empty,g:crate::header_graph::Graph,projection:CapturedProjection) -> bool
        where GraphRead:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
    {
        &&& graph_read.ensures((owner,requested.commit),Ok(g.commit))
        &&& graph_read.ensures((owner,g.state_id),Ok(g.state))
        &&& (crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
        &&& ((crate::header_graph::kv_edge(*g.state).is_none() && empty.ensures((),projection))
            || exists|id:crate::ObjectId| #[trigger] resolve.ensures((owner,id),Ok(projection))
                && (crate::header_graph::kv_edge(*g.state) matches Some(edge)
                    && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns)))
    }

    /// Recover the KV component through the actual commit and state graph reader.
    pub(crate) fn decode_audit_root_graph<S,GraphRead,Read,L,B,Decode,R,Project,Empty>(
        namespace:&str,key:&str,owner:&u64,requested:crate::RootState,recovered:Option<crate::RootState>,
        graph_version:crate::ObjectFormatVersion,graph_read:GraphRead,resolve:Project,empty:Empty,
        state:S,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where GraphRead:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|id:crate::ObjectId| #[trigger] graph_read.requires((owner,id)), empty.requires(()),
            forall|id:crate::ObjectId| #[trigger] resolve.requires((owner,id)),
            forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures (recovered != Some(requested) ==> out == Err(errors.0)),
            out matches Ok(Some(intent)) ==> exists|g:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,g,projection)
                && selected_overlay_decode(&projection.overlay,
                    vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),decode,intent)
                && selected_checkpoint_decode(&projection,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),state,load_page,versions,maximum,load,source@,decode,intent),

    {
        let graph = |principal:&u64,root:crate::RootState|
            -> (result:Result<(crate::header_graph::Graph,Option<crate::ObjectId>),u8>)
            requires principal == owner, root == requested,
            ensures result matches Ok((g,head)) ==>
                graph_read.ensures((owner,requested.commit),Ok(g.commit))
                && graph_read.ensures((owner,g.state_id),Ok(g.state))
                && (crate::header_graph::state_edge(*g.commit) matches Some(edge)
                    && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
                && match head {
                    None => crate::header_graph::kv_edge(*g.state).is_none(),
                    Some(id) => crate::header_graph::kv_edge(*g.state) matches Some(edge)
                        && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns),
                },
        {
            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {
                Ok(value) => Ok(value),
                Err(_) => Err(errors.1),
            }
        };
        let out = decode_captured_checkpoint(namespace,key,owner,requested,recovered,graph,resolve,empty,
            state,load_page,versions,maximum,load,read,decode,errors,source);
        proof {
            if let Ok(Some(intent)) = &out {
                let (g,p) = choose|g:crate::header_graph::Graph,p:CapturedProjection|
                    #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,g,p)
                    && selected_overlay_decode(&p.overlay,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),decode,*intent)
                && selected_checkpoint_decode(&p,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),state,load_page,versions,maximum,load,source@,decode,*intent);
                if graph.ensures((owner,requested),Ok((g,None))) {
                    assert(empty.ensures((),p));
                } else {
                    let head = choose|head:crate::ObjectId| #[trigger] graph.ensures((owner,requested),Ok((g,Some(head))))
                        && #[trigger] resolve.ensures((owner,head),Ok(p));
                    assert(crate::header_graph::kv_edge(*g.state).unwrap().fields().1 == head);
                }
                assert(audit_graph_selected(owner,requested,graph_read,resolve,empty,g,p));
                assert(exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                    #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,captured,projection));

            }
        }
        out
    }

    /// Rebuild the audit checkpoint and overlay from the selected owner's delta chain.
    pub(crate) fn replay_audit_projection<'a,S,L,M,I,K,W,A>(owner:&'a u64,head:crate::ObjectId,load:L,measure:M,start:I,
        values:(K,W),translate:A) -> (out:Result<CapturedProjection,u8>)
        where L:Fn(&u64,crate::ObjectId)->Result<crate::delta_chain::Head,u8>,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
            I:FnOnce(&'a u64)->S,
            K:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),u8>+Copy,
            W:Fn(S,&Slot)->Result<(S,Vec<u8>),u8>+Copy,
            A:Fn(crate::ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|p:&u64,id:crate::ObjectId| #[trigger] load.requires((p,id)),
            forall|tree:Option<crate::ObjectId>| #[trigger] measure.requires((owner,tree)),
            start.requires((owner,)),
            forall|s:S,t:Option<crate::ObjectId>,key:&Vec<u8>| #[trigger] values.0.requires((s,t,key)),
            forall|s:S,v:&Slot| #[trigger] values.1.requires((s,v)),
            forall|id:crate::ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
        ensures out matches Ok(projection) ==>
            crate::projection_recovery::recovered(owner,head,load,measure,(projection,()))
            && crate::projection_recovery::recovered_batches(owner,head,load,measure,start,values.0,values.1,(projection,())),
    {
        match crate::projection_recovery::read(owner,head,load,measure,start,values,translate) {
            Ok((projection,())) => Ok(projection),
            Err(_) => Err(3),
        }
    }

    spec fn audit_projection_replayed<G,D,M>(owner:&u64,root:crate::RootState,graph:G,delta:D,measure:M,
        captured:crate::header_graph::Graph,projection:CapturedProjection) -> bool
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            D:Fn(&u64,crate::ObjectId)->Result<crate::delta_chain::Head,u8>,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
    {
        &&& graph.ensures((owner,root.commit),Ok(captured.commit))
        &&& graph.ensures((owner,captured.state_id),Ok(captured.state))
        &&& match crate::header_graph::kv_edge(*captured.state) {
            Some(edge) => crate::projection_recovery::recovered(owner,edge.fields().1,delta,measure,(projection,())),
            None => projection.overlay.is_empty_snapshot() && projection.tree.is_none(),
        }
    }

    /// Read and admit a projection record without losing the storage witness at retry.
    fn read_replayed_projection_record<S,Probe,Read,F>(
        owner:&u64,id:crate::ObjectId,state:S,probe:Probe,read:Read,version:crate::ObjectFormatVersion,
        check:F,source:Ghost<spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool>,
    ) -> (out:Result<crate::delta_chain::Head,u8>)
        where Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
            Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
            F:Fn(&[u8])->Option<u8>+Copy,
        requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
            forall|s:S| #[trigger] read.requires((s,owner,id)),
            forall|key:&[u8]| #[trigger] check.requires((key,)),
            forall|before:S,after:S,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] probe.ensures((before,owner,id),Ok((after,Some(r)))) ==> (source@)(*owner,id,*r),
            forall|before:S,after:S,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(r))))
                    ==> (source@)(*owner,id,*r),
        ensures out matches Ok(head) ==> exists|r:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head))
            && (source@)(*owner,id,*r),
    {
        let fetch = |p:&u64,key:crate::ObjectId| -> (out:Result<std::sync::Arc<crate::ObjectRecord>,u8>)
            requires p == owner, key == id,
            ensures out matches Ok(r) ==> (source@)(*p,key,*r),
        {
            let record = crate::read_admission::read_until_current(p,key,state,probe,read)?.ok_or(3u8)?;
            proof {
                if !(source@)(*owner,id,*record) {
                    assert forall|before:S,after:S|
                        !#[trigger] probe.ensures((before,owner,id),Ok((after,Some(record)))) by {}
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(record)))) by {}
                    assert(false);
                }
            }
            Ok(record)
        };
        match crate::projection_record::read_at(owner,id,version,crate::projection_record::ROOT_LABEL,fetch,check) {
            Ok(head) => {
                proof {
                    let r = choose|r:std::sync::Arc<crate::ObjectRecord>|
                        #[trigger] fetch.ensures((owner,id),Ok(r)) &&
                        crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head));
                    assert((source@)(*owner,id,*r));
                }
                Ok(head)
            },
            Err(crate::projection_record::LoadError::Source(e)) => Err(e),
            Err(crate::projection_record::LoadError::Record(..)) => Err(3),
        }
    }

    pub(crate) open spec fn selected_component(g:crate::header_graph::Graph) -> Option<crate::ObjectId> {
        match crate::header_graph::kv_edge(*g.state) {
            Some(edge) => Some(edge.fields().1),
            None => None,
        }
    }

    pub(crate) open spec fn admitted_projection_record(owner:&u64,id:crate::ObjectId,
        version:crate::ObjectFormatVersion,check:impl Fn(&[u8])->Option<u8>,head:crate::delta_chain::Head,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool,
    ) -> bool {
        exists|r:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head))
            && source(*owner,id,*r)
    }

    pub(crate) open spec fn step_head(steps:Seq<crate::delta_chain::Step>,end:Option<crate::ObjectId>,i:int) -> crate::delta_chain::Head {
        let step = steps[i];
        crate::delta_chain::Head::Delta {
            previous: if i+1 < steps.len() {Some(steps[i+1].object)} else {end},
            depth:step.depth,delta_bytes:step.delta_bytes,mutations:step.mutations,totals:step.totals,
        }
    }

    pub(crate) open spec fn admitted_chain<F>(owner:&u64,id:crate::ObjectId,version:crate::ObjectFormatVersion,check:F,
        chain:crate::delta_chain::Chain,end:Option<crate::ObjectId>,projection:CapturedProjection,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool) -> bool
        where F:Fn(&[u8])->Option<u8>,
    {
        let steps = chain.newest_first@;
        &&& projection.head == Some(id) && projection.tree == chain.tree
        &&& projection.overlay.ordered_snapshot()
        &&& (forall|key:Seq<u8>| #[trigger] projection.overlay.presence(key) ==
            crate::projection_recovery::after_chain(steps,steps.len() as nat,key))
        &&& (if steps.len() == 0 {end == Some(id)} else {steps[0].object == id})
        &&& (forall|i:int| 0 <= i < steps.len() ==> #[trigger] admitted_projection_record(
            owner,steps[i].object,version,check,step_head(steps,end,i),source))
        &&& match end {
            Some(last) => admitted_projection_record(owner,last,version,check,
                crate::delta_chain::Head::Checkpoint {tree:chain.tree,totals:chain.totals},source),
            None => chain.tree.is_none() && crate::delta_chain::zero(chain.totals),
        }
    }

    pub(crate) open spec fn audit_record_chain<G,F>(owner:&u64,root:crate::RootState,graph:G,
        version:crate::ObjectFormatVersion,check:F,captured:crate::header_graph::Graph,projection:CapturedProjection,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool) -> bool
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            F:Fn(&[u8])->Option<u8>,
    {
        &&& graph.ensures((owner,root.commit),Ok(captured.commit))
        &&& graph.ensures((owner,captured.state_id),Ok(captured.state))
        &&& source(*owner,root.commit,*captured.commit)
        &&& source(*owner,captured.state_id,*captured.state)
        &&& match crate::header_graph::kv_edge(*captured.state) {
            Some(edge) => exists|c:crate::delta_chain::Chain,end:Option<crate::ObjectId>|
                #[trigger] admitted_chain(owner,edge.fields().1,version,check,c,end,projection,source),
            None => projection.overlay.is_empty_snapshot() && projection.tree.is_none(),
        }
    }

    /// Decode an audit intent using the projection rebuilt from the owning component.
    fn decode_replayed_audit<'a,S,T,Q,G,Probe,Point,F,M,I,K,W,A,Read,L,B,Decode,R>(
        namespace:&str,key:&str,owner:&'a u64,requested:crate::RootState,recovered:Option<crate::RootState>,
        graph_version:crate::ObjectFormatVersion,graph_read:G,point:(Q,Probe,Point),delta_version:crate::ObjectFormatVersion,check:F,measure:M,start:I,values:(K,W),translate:A,
        state:T,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
        storage:Ghost<spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool>,
    ) -> (out:Result<Option<R>,u8>)
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Q:Copy, Probe:Fn(Q,&u64,crate::ObjectId)->Result<(Q,Option<std::sync::Arc<crate::ObjectRecord>>),u8>+Copy,
            Point:Fn(Q,&u64,crate::ObjectId)->Result<(Q,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>+Copy,
            F:Fn(&[u8])->Option<u8>+Copy,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
            I:FnOnce(&'a u64)->S,
            K:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),u8>+Copy,
            W:Fn(S,&Slot)->Result<(S,Vec<u8>),u8>+Copy,
            A:Fn(crate::ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
            Read:Fn(T,crate::ObjectId)->Result<(T,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id:crate::ObjectId| #[trigger] graph_read.requires((owner,id)),
            forall|id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] graph_read.ensures((owner,id),Ok(r)) ==> (storage@)(*owner,id,*r),
            forall|q:Q,p:&u64,id:crate::ObjectId| #[trigger] point.1.requires((q,p,id)),
            forall|q:Q,p:&u64,id:crate::ObjectId| #[trigger] point.2.requires((q,p,id)),
            forall|q:Q,s:Q,p:&u64,id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] point.1.ensures((q,p,id),Ok((s,Some(r)))) ==> (storage@)(*p,id,*r),
            forall|q:Q,s:Q,p:&u64,id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] point.2.ensures((q,p,id),Ok((s,crate::read_admission::Attempt::Found(r))))
                    ==> (storage@)(*p,id,*r),
            forall|key:&[u8]| #[trigger] check.requires((key,)),
            forall|tree:Option<crate::ObjectId>| #[trigger] measure.requires((owner,tree)),
            start.requires((owner,)),
            forall|s:S,t:Option<crate::ObjectId>,key:&Vec<u8>| #[trigger] values.0.requires((s,t,key)),
            forall|s:S,v:&Slot| #[trigger] values.1.requires((s,v)),
            forall|id:crate::ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
            forall|s:T,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures (recovered != Some(requested) ==> out == Err(errors.0)),
            out matches Ok(Some(_)) ==> exists|g:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] audit_record_chain(owner,requested,graph_read,delta_version,check,g,projection,storage@),

    {
        let delta = |p:&u64,id:crate::ObjectId| -> (out:Result<crate::delta_chain::Head,u8>)
            ensures out matches Ok(head) ==> admitted_projection_record(p,id,delta_version,check,head,storage@),
        {
            read_replayed_projection_record(p,id,point.0,point.1,point.2,delta_version,check,storage)
        };
        let resolve = |_p:&u64,id:crate::ObjectId| -> (out:Result<CapturedProjection,u8>)
            ensures out matches Ok(projection) ==>
                crate::projection_recovery::recovered(owner,id,delta,measure,(projection,())),
        { replay_audit_projection(owner,id,delta,measure,start,values,translate) };
        let empty = || -> (out:CapturedProjection)
            ensures out.overlay.is_empty_snapshot(), out.tree.is_none(),
        {
            CapturedProjection { head:None, tree:None, overlay:crate::overlay::OverlayMap::empty(),
                depth:0,delta_bytes:0,totals:crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},
                boundary:None }
        };
        let out = decode_audit_root_graph(namespace,key,owner,requested,recovered,graph_version,graph_read,resolve,
            empty,state,load_page,versions,maximum,load,read,decode,errors,source);
        proof {
            if let Ok(Some(_)) = &out {
                let (g,p) = choose|g:crate::header_graph::Graph,p:CapturedProjection|
                    #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,g,p);
                if empty.ensures((),p) {
                    assert(p.overlay.is_empty_snapshot() && p.tree.is_none());
                }
                assert forall|id:crate::ObjectId| #[trigger] resolve.ensures((owner,id),Ok(p))
                    implies crate::projection_recovery::recovered(owner,id,delta,measure,(p,())) by {}
                assert(audit_projection_replayed(owner,requested,graph_read,delta,measure,g,p));
                let ghost selected = selected_component(g);
                if let Some(id) = selected {
                    assert(crate::projection_recovery::recovered(owner,id,delta,measure,(p,())));
                    reveal(crate::projection_recovery::recovered);
                    let (chain,end,m) = choose|chain:crate::delta_chain::Chain,end:Option<crate::ObjectId>,
                        m:crate::projection_recovery::Measured<(),()>|
                        #[trigger] crate::delta_chain::complete(owner,id,chain,end,delta)
                        && #[trigger] measure.ensures((owner,chain.tree),Ok(m))
                        && p.head == Some(id) && p.tree == chain.tree && p.overlay.ordered_snapshot()
                        && (forall|key:Seq<u8>| #[trigger] p.overlay.presence(key) ==
                            crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first.len() as nat,key));
                    let steps = chain.newest_first@;
                    if steps.len() != 0 {
                        crate::delta_chain::at(owner,id,steps,end,delta,0);
                    } else {
                        crate::delta_chain::empty_end(owner,id,steps,end,delta);
                    }
                    assert forall|i:int| 0 <= i < steps.len() implies
                        #[trigger] admitted_projection_record(owner,steps[i].object,delta_version,check,
                            step_head(steps,end,i),storage@) by {
                        crate::delta_chain::at(owner,id,steps,end,delta,i);
                    }
                    if let Some(checkpoint) = end {
                        assert(admitted_projection_record(owner,checkpoint,delta_version,check,
                            crate::delta_chain::Head::Checkpoint {tree:chain.tree,totals:chain.totals},storage@));
                    }
                    assert(exists|c:crate::delta_chain::Chain,last:Option<crate::ObjectId>|
                        #[trigger] admitted_chain(owner,id,delta_version,check,c,last,p,storage@)) by {
                        assert(admitted_chain(owner,id,delta_version,check,chain,end,p,storage@));
                    }
                }

                assert(audit_record_chain(owner,requested,graph_read,delta_version,check,g,p,storage@));
                assert(exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                    #[trigger] audit_record_chain(owner,requested,graph_read,delta_version,check,captured,projection,storage@));
            }
        }
        out
    }

    }
