//! Return the original decoded row only when it belongs to the requested index.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{std_specs::iter::IteratorSpec, string::StringSliceAdditionalSpecFns};

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;
/// Host-only storage namespace shared by point operations and atomic batches.
pub(super) const AUDIT_SYSTEM_NAMESPACE: &str = "system:control:audit";

/// Preserve the historical audit key encoding used by the hosted store.
pub(super) fn system_key(namespace: &str, key: &str) -> (encoded: String)
    ensures encoded@ == namespace@ + seq![':'] + key@,
{
    let mut encoded = namespace.to_owned();
    encoded.push(':');
    encoded.push_str(key);
    encoded
}

/// Encode the prefix and exclusive cursor in the same logical audit namespace.
pub(super) fn system_page_bounds(namespace:&str,prefix:&str,after:Option<&str>)
    -> (bounds:(String,Option<String>))
    ensures bounds.0@ == namespace@ + seq![':'] + prefix@,
        match after {
            None => bounds.1.is_none(),
            Some(cursor) => bounds.1 matches Some(encoded)
                && encoded@ == namespace@ + seq![':'] + cursor@,
        },
{
    let full_prefix = system_key(namespace,prefix);
    let full_after = after.map(|cursor:&str| -> (encoded:String)
        ensures encoded@ == namespace@ + seq![':'] + cursor@,
    { system_key(namespace,cursor) });
    (full_prefix,full_after)
}

pub(super) const SESSION_CENSUS_NAMESPACES: [&str;3] =
    ["audit:session_index","audit:session_entries","audit:chain_heads"];

/// Select one census source, retaining its logical namespace.
pub(super) fn session_census_namespace(index:usize) -> (namespace:&'static str)
    requires index < 3,
    ensures namespace == SESSION_CENSUS_NAMESPACES[index as int],
{
    SESSION_CENSUS_NAMESPACES[index]
}

/// A census key carries the session text before its first colon. Legacy
/// session keys may consist of the session text alone.
pub(super) fn session_census_prefix(key:&str) -> (prefix:&str)
    ensures census_prefix_of(prefix.spec_bytes(),key.spec_bytes()),
{
    let bytes = key.as_bytes();
    let mut index = 0usize;
    while index < bytes.len()
        invariant
            index <= bytes.len(), bytes@ == key.spec_bytes(),
            forall|i:int| 0 <= i < index && vstd::utf8::is_char_boundary(key.spec_bytes(),i)
                ==> #[trigger] bytes@[i] != b':',
        decreases bytes.len() - index,
    {
        if bytes[index] == b':' && key.is_char_boundary(index) {
            let prefix = key.split_at(index).0;
            assert(census_prefix_of(prefix.spec_bytes(),key.spec_bytes()));
            return prefix;
        }
        index = index.saturating_add(1);
    }
    assert(key.spec_bytes().take(key.len() as int) =~= key.spec_bytes());
    key
}

/// Decode the session text in a census key, preserving legacy spellings.
pub(super) fn session_census_id<E,Legacy:FnOnce(&[u8])->Result<[u8;16],E>>(
    key:&str,legacy:Legacy,
) -> (out:Result<[u8;16],E>)
    requires forall|text:&[u8]| census_prefix_of(text@,key.spec_bytes()) ==> legacy.requires((text,)),
    ensures forall|text:Seq<u8>,id:[u8;16]| census_prefix_of(text,key.spec_bytes())
            && #[trigger] astrid_core::uuid_text::spells(id@,text) ==> out == Ok(id),
{
    let prefix = session_census_prefix(key);
    let text = prefix.as_bytes();
    assert(text@ == prefix.spec_bytes());
    let out = astrid_core::uuid_text::decode_compatible(text,legacy);
    proof {
        assert forall|other:Seq<u8>,id:[u8;16]| census_prefix_of(other,key.spec_bytes())
            && #[trigger] astrid_core::uuid_text::spells(id@,other) implies out == Ok(id) by {
            census_prefix_unique(other,text@,key.spec_bytes());
        }
    }
    out
}

pub(super) open spec fn census_prefix_of(prefix:Seq<u8>, key:Seq<u8>) -> bool {
    &&& prefix.len() <= key.len()
    &&& prefix == key.take(prefix.len() as int)
    &&& forall|i:int| 0 <= i < prefix.len() && vstd::utf8::is_char_boundary(key,i)
        ==> #[trigger] key[i] != b':'
    &&& prefix.len() < key.len() ==> key[prefix.len() as int] == b':'
        && vstd::utf8::is_char_boundary(key,prefix.len() as int)
}

proof fn census_prefix_unique(left:Seq<u8>,right:Seq<u8>,key:Seq<u8>)
    requires census_prefix_of(left,key), census_prefix_of(right,key),
    ensures left == right,
{
    if left.len() < right.len() {
        assert(key[left.len() as int] != b':');
    } else if right.len() < left.len() {
        assert(key[right.len() as int] != b':');
    }
}

/// Collect the sessions represented in all three supplied index sources.
pub(super) fn census_sessions<Decode:Fn(&String)->Option<u128>>(
    legacy:&[String], indexed:&[String], heads:&[String], decode:Decode,
) -> (out:std::collections::HashSet<u128>)
    requires forall|key:&String| decode.requires((key,)),
        forall|key:&String,x:Option<u128>,y:Option<u128>|
            decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
    ensures vstd::std_specs::hash::hash_set_inv(&out),
        forall|id:u128| #[trigger] out@.contains(id) ==
            (census_decoded(legacy@,decode,id) || census_decoded(indexed@,decode,id)
                || census_decoded(heads@,decode,id)),
{
    let mut sessions = std::collections::HashSet::new();
    collect_census_source(legacy,&mut sessions,&decode);
    collect_census_source(indexed,&mut sessions,&decode);
    collect_census_source(heads,&mut sessions,&decode);
    sessions
}

pub(super) open spec fn census_decoded<Decode:Fn(&String)->Option<u128>>(
    keys:Seq<String>,decode:Decode,id:u128,
) -> bool {
    exists|i:int| 0 <= i < keys.len() && #[trigger] decode.ensures((&keys[i],),Some(id))
}

fn collect_census_source<Decode:Fn(&String)->Option<u128>>(
    keys:&[String],sessions:&mut std::collections::HashSet<u128>,decode:&Decode,
)
    requires vstd::std_specs::hash::hash_set_inv(old(sessions)),
        forall|key:&String| decode.requires((key,)),
        forall|key:&String,x:Option<u128>,y:Option<u128>|
            decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
    ensures vstd::std_specs::hash::hash_set_inv(final(sessions)),
        forall|id:u128| #[trigger] final(sessions)@.contains(id) ==
            (old(sessions)@.contains(id) || census_decoded(keys@,*decode,id)),
{
    let ghost start = sessions@;
    let mut i = 0usize;
    while i < keys.len()
        invariant i <= keys.len(), vstd::std_specs::hash::hash_set_inv(sessions),
            forall|key:&String| decode.requires((key,)),
            forall|key:&String,x:Option<u128>,y:Option<u128>|
                decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
            forall|id:u128| #[trigger] sessions@.contains(id) ==
                (start.contains(id) || census_decoded(keys@.take(i as int),*decode,id)),
        decreases keys.len()-i,
    {
        let key = &keys[i];
        let result = decode(key);
        let ghost before = sessions@;
        if let Some(session) = result {
            sessions.insert(session);
        }
        assert forall|id:u128| #[trigger] sessions@.contains(id) ==
            (start.contains(id) || census_decoded(keys@.take(i as int+1),*decode,id)) by {
            let earlier = keys@.take(i as int);
            let next = keys@.take(i as int+1);
            assert(next =~= earlier.push(keys@[i as int]));
            if census_decoded(next,*decode,id) {
                let j = choose|j:int| 0 <= j < next.len()
                    && #[trigger] decode.ensures((&next[j],),Some(id));
                if j < i {
                    assert(next[j] == earlier[j]);
                    assert(census_decoded(earlier,*decode,id));
                } else {
                    assert(next[j] == keys@[i as int]);
                    assert(result == Some(id));
                }
            }
            if census_decoded(earlier,*decode,id) {
                let j = choose|j:int| 0 <= j < earlier.len()
                    && #[trigger] decode.ensures((&earlier[j],),Some(id));
                assert(next[j] == earlier[j]);
                assert(census_decoded(next,*decode,id));
            }
            if result == Some(id) {
                assert(next[i as int] == keys@[i as int]);
                assert(census_decoded(next,*decode,id));
            }
            assert(before.contains(id) == (start.contains(id) || census_decoded(earlier,*decode,id)));
        }
        i = i.saturating_add(1);
    }
    assert(keys@.take(i as int) =~= keys@);
}

/// The logical suffix of a key returned by the scoped storage adapter.
pub(super) open spec fn projected_key(
    key: Seq<u8>, namespace: Seq<u8>, full_prefix: Seq<u8>,
) -> Option<Seq<u8>> {
    if namespace.len() <= key.len() && full_prefix.len() <= key.len()
        && key.take(namespace.len() as int) == namespace
        && key.take(full_prefix.len() as int) == full_prefix
        && vstd::utf8::is_char_boundary(key, namespace.len() as int)
    {
        Some(key.skip(namespace.len() as int))
    } else {
        None
    }
}

fn project_key(key: &str, namespace: &str, full_prefix: &str) -> (logical: Option<String>)
    ensures match logical {
        None => projected_key(key.spec_bytes(), namespace.spec_bytes(), full_prefix.spec_bytes()).is_none(),
        Some(name) => projected_key(key.spec_bytes(), namespace.spec_bytes(), full_prefix.spec_bytes())
            == Some(vstd::utf8::encode_utf8(name@)),
    },
{
    let raw = key.as_bytes();
    let namespace_bytes = namespace.as_bytes();
    let prefix_bytes = full_prefix.as_bytes();
    let in_namespace = raw.starts_with(namespace_bytes);
    let in_prefix = raw.starts_with(prefix_bytes);
    assert(in_namespace == (namespace_bytes.len() <= raw.len() && raw@.take(namespace_bytes.len() as int) == namespace_bytes@)) by {
        if in_namespace { assert(raw@.take(namespace_bytes.len() as int) =~= namespace_bytes@); }
    }
    assert(in_prefix == (prefix_bytes.len() <= raw.len() && raw@.take(prefix_bytes.len() as int) == prefix_bytes@)) by {
        if in_prefix { assert(raw@.take(prefix_bytes.len() as int) =~= prefix_bytes@); }
    }
    if !in_namespace || !in_prefix || !key.is_char_boundary(namespace.len()) {
        return None;
    }
    let (_, suffix) = key.split_at(namespace.len());
    Some(suffix.to_owned())
}

pub(super) open spec fn system_page_render(namespace: &str, prefix: &str) -> spec_fn(String) -> Option<Seq<u8>> {
    |key: String| projected_key(vstd::utf8::encode_utf8(key@), namespace.spec_bytes(), prefix.spec_bytes())
}

/// Project the ordered backend page without substituting or reordering keys.
pub(super) fn project_system_page(
    keys: Vec<String>, namespace_prefix: &str, full_prefix: &str,
) -> (page: Vec<String>)
    ensures
        page.len() <= keys.len(),
        page@.map_values(|key: String| vstd::utf8::encode_utf8(key@))
            == keys@.filter_map(system_page_render(namespace_prefix, full_prefix)),
{
    let ghost original = keys@;
    let ghost render = system_page_render(namespace_prefix, full_prefix);
    let mut remaining = keys.into_iter();
    let mut page = Vec::new();
    let ghost mut n = 0int;
    loop
        invariant
            0 <= n <= original.len(), remaining.remaining() == original.skip(n),
            original == keys@, render == system_page_render(namespace_prefix, full_prefix),
            page.len() <= n,
            page@.map_values(|key: String| vstd::utf8::encode_utf8(key@)) == original.take(n).filter_map(render),
        decreases original.len() - n,
    {
        let Some(key) = remaining.next() else {
            assert(n == original.len());
            assert(original.take(n) =~= original);
            return page;
        };
        assert(key == original[n]);
        let key_text: &str = &key;
        let ghost before = page@;
        let logical = project_key(key_text, namespace_prefix, full_prefix);
        assert(key_text@ == original[n]@);
        assert(render(original[n]) == projected_key(
            key_text.spec_bytes(), namespace_prefix.spec_bytes(), full_prefix.spec_bytes()));
        proof { original.lemma_filter_map_take_succ(render, n); }
        if let Some(logical) = logical {
            let ghost bytes = vstd::utf8::encode_utf8(logical@);
            assert(render(original[n]) == Some(bytes));
            page.push(logical);
            assert(page@.map_values(|key: String| vstd::utf8::encode_utf8(key@))
                =~= before.map_values(|key: String| vstd::utf8::encode_utf8(key@)).push(bytes));
            assert(before.map_values(|key: String| vstd::utf8::encode_utf8(key@)).push(bytes)
                =~= original.take(n).filter_map(render) + seq![bytes]);
        } else {
            assert(render(original[n]).is_none());
            assert(original.take(n + 1).filter_map(render) =~= original.take(n).filter_map(render));
        }
        proof { n = n + 1; };
    }
}

/// Bind all arguments carried to a write in the fixed audit scope.
pub(super) fn system_write<T>(namespace: &str, key: &str, value: T)
    -> (write: (String, T))
    ensures write.0@ == namespace@ + seq![':'] + key@,
        write.1 == value,
{
    (system_key(namespace, key), value)
}

/// Translate an audit batch item while retaining the original operation payload.
pub(super) fn system_batch_item<T,U,Build>(
    namespace:&str, key:&str, payload:T, build:Build,
) -> (out:U)
    where Build:FnOnce(&str,String,T)->U,
    requires forall|encoded:String| encoded@ == namespace@ + seq![':'] + key@
        ==> #[trigger] build.requires((AUDIT_SYSTEM_NAMESPACE,encoded,payload)),
    ensures exists|encoded:String| encoded@ == namespace@ + seq![':'] + key@
        && #[trigger] build.ensures((AUDIT_SYSTEM_NAMESPACE,encoded,payload),out),
{
    build(AUDIT_SYSTEM_NAMESPACE,system_key(namespace,key),payload)
}

/// Translate every item of a batch before passing the vectors to validation.
pub(super) fn translate_batch_items<'a,T,U,Convert:Fn(&'a T)->U>(
    items:&'a [T], convert:Convert,
) -> (out:Vec<U>)
    requires forall|i:int| 0 <= i < items@.len() ==> #[trigger] convert.requires((&items@[i],)),
    ensures out.len() == items.len(),
        forall|i:int| 0 <= i < items@.len() ==> #[trigger] convert.ensures((&items@[i],),out@[i]),
{
    let mut out = Vec::with_capacity(items.len());
    let mut index = 0;
    while index < items.len()
        invariant
            index <= items.len(), out.len() == index,
            forall|i:int| 0 <= i < items@.len() ==> #[trigger] convert.requires((&items@[i],)),
            forall|i:int| 0 <= i < index ==> #[trigger] convert.ensures((&items@[i],),out@[i]),
        decreases items.len() - index,
    {
        out.push(convert(&items[index]));
        index = index.saturating_add(1);
    }
    out
}

pub(super) enum Index {
    Entry(u128),
    Session(u128),
}

pub(super) struct Coordinates {
    pub(super) entry: u128,
    pub(super) session: u128,
}

impl Index {
    pub(super) open spec fn matches(self, at: Coordinates) -> bool {
        match self {
            Self::Entry(id) => id == at.entry,
            Self::Session(id) => id == at.session,
        }
    }

    pub(super) fn bind<R, F: FnOnce(&R) -> Coordinates>(self, row: R, coordinates: F) -> (out: Result<R, ()>)
        requires coordinates.requires((&row,)),
        ensures exists|at: Coordinates| #[trigger] coordinates.ensures((&row,), at)
            && out == if self.matches(at) { Ok(row) } else { Err(()) },
    {
        let at = coordinates(&row);
        assert(coordinates.ensures((&row,), at));
        let belongs = match self {
            Self::Entry(id) => id == at.entry,
            Self::Session(id) => id == at.session,
        };
        assert(belongs == self.matches(at));
        if belongs { Ok(row) } else { Err(()) }
    }
}
pub(super) open spec fn principal_matches(actual: Option<&str>, expected: Option<&str>) -> bool {
    match (actual, expected) {
        (Some(actual), Some(expected)) => actual@ == expected@,
        (None, None) => true,
        _ => false,
    }
}

/// A principal chain cannot include another owner or the system chain.
pub(super) fn same_principal(actual: Option<&str>, expected: Option<&str>) -> (matches: bool)
    ensures matches == principal_matches(actual, expected),
{
    match (actual, expected) {
        (Some(actual), Some(expected)) => actual == expected,
        (None, None) => true,
        _ => false,
    }
}

/// Keep the original row only when it passes the caller’s selection.
pub(super) fn bind_selected_row<R, Accept: FnOnce(&R) -> bool>(
    row: R, accept: Accept,
) -> (selected: Option<R>)
    requires accept.requires((&row,)),
    ensures match selected {
        Some(retained) => retained == row && accept.ensures((&row,), true),
        None => accept.ensures((&row,), false),
    },
{
    if accept(&row) { Some(row) } else { None }
}

pub(crate) const NS_HTTP_PENDING: &str = "audit:http_pending";

/// A pending-index write carries the canonical key and its selected operation.
pub(super) enum PendingMutation {
    Set([u8;36]),
    Delete([u8;36]),
}

pub(super) fn pending_mutation(id:&[u8;16], pending:bool) -> (out:PendingMutation)
    ensures match out {
        PendingMutation::Set(key) => pending && astrid_core::uuid_text::spells(id@,key@),
        PendingMutation::Delete(key) => !pending && astrid_core::uuid_text::spells(id@,key@),
    },
{
    let key = astrid_core::uuid_text::encode(id);
    if pending { PendingMutation::Set(key) } else { PendingMutation::Delete(key) }
}

/// Dispatch a logical audit key to exactly the selected storage mutation.
pub(super) fn dispatch_pending_mutation<T,Set,Delete>(
    id:&[u8;16], pending:bool, set:Set, delete:Delete,
) -> (out:T)
    where Set:FnOnce(&str,[u8;36])->T, Delete:FnOnce(&str,[u8;36])->T,
    requires
        forall|key:[u8;36]| pending && astrid_core::uuid_text::spells(id@,key@)
            ==> set.requires((NS_HTTP_PENDING,key)),
        forall|key:[u8;36]| !pending && astrid_core::uuid_text::spells(id@,key@)
            ==> delete.requires((NS_HTTP_PENDING,key)),
    ensures exists|key:[u8;36]| #[trigger] astrid_core::uuid_text::spells(id@,key@)
        && if pending { set.ensures((NS_HTTP_PENDING,key),out) }
            else { delete.ensures((NS_HTTP_PENDING,key),out) },
{
    match pending_mutation(id,pending) {
        PendingMutation::Set(key) => set(NS_HTTP_PENDING,key),
        PendingMutation::Delete(key) => delete(NS_HTTP_PENDING,key),
    }
}

/// A completion can retire only its referenced pending request.
pub(super) fn pending_retirement<K,Id,Linked>(
    target:u128, request:Option<&K>, identity:Id, linked:Linked,
) -> (out:Option<u128>)
    where Id:FnOnce(&K)->u128, Linked:FnOnce(&K)->bool,
    requires
        request matches Some(row) ==> identity.requires((row,)),
        request matches Some(row) ==> linked.requires((row,)),
    ensures match request {
        None => out.is_none(),
        Some(row) => {
            &&& out.is_some() ==> out == Some(target) && identity.ensures((row,),target)
                && linked.ensures((row,),true)
            &&& out.is_none() ==> (exists|id:u128| #[trigger] identity.ensures((row,),id) && id != target)
                || linked.ensures((row,),false)
        },
    },
{
    let row = request?;
    let id = identity(row);
    if id == target && linked(row) { Some(target) } else { None }
}

/// Preserve a pending index key through the asynchronous receipt lookup.
pub(super) struct PendingKey([u8; 16]);

impl PendingKey {
    pub(super) closed spec fn decoded(&self) -> [u8; 16] { self.0 }

    pub(super) fn decode<E, Legacy: FnOnce(&[u8]) -> Result<[u8; 16], E>>(
        key: &[u8], legacy: Legacy,
    ) -> (out: Result<Self, E>)
        requires legacy.requires((key,)),
        ensures
            forall|id: [u8; 16]| #[trigger] astrid_core::uuid_text::spells(id@, key@)
                ==> (out matches Ok(address) && address.decoded() == id),
            !(exists|id: [u8; 16]| #[trigger] astrid_core::uuid_text::spells(id@, key@))
                ==> legacy.ensures((key,), match out { Ok(address) => Ok(address.decoded()), Err(error) => Err(error) }),
    {
        let id = astrid_core::uuid_text::decode_compatible(key, legacy)?;
        Ok(Self(id))
    }

    pub(super) fn lookup_id(&self) -> (id: [u8; 16])
        ensures id == self.decoded(),
    {
        self.0
    }

    pub(super) fn retain<R, Id: FnOnce(&R) -> [u8; 16], Pending: FnOnce(&R) -> bool>(
        self, row: R, row_id: Id, is_pending: Pending,
    ) -> (out: Option<R>)
        requires row_id.requires((&row,)), is_pending.requires((&row,)),
        ensures
            out matches Some(entry) ==> entry == row
                && row_id.ensures((&row,), self.decoded()) && is_pending.ensures((&row,), true),
            out.is_none() ==> (exists|id: [u8; 16]| #[trigger] row_id.ensures((&row,), id) && id != self.decoded())
                || is_pending.ensures((&row,), false),
    {
        let actual = row_id(&row);
        let expected = self.0;
        if actual.as_slice() != expected.as_slice() {
            assert(actual@ != expected@);
            return None;
        }
        assert(actual@ =~= expected@);
        assert(actual == expected);
        bind_selected_row(row, is_pending)
    }
}

/// An ordered pending page that can advance only after accepting the current receipt.
pub(super) struct PendingPage<R> {
    remaining: std::vec::IntoIter<String>,
    rows: Vec<R>,
    _original: Ghost<Seq<String>>,
}

pub(super) enum PendingPageStep<R> {
    Complete(Vec<R>),
    Lookup(PendingPageLookup<R>),
}

pub(super) struct PendingPageLookup<R> {
    page: PendingPage<R>,
    key: String,
}

pub(super) struct PendingPageReceipt<R> {
    lookup: PendingPageLookup<R>,
    address: PendingKey,
}

impl<R> PendingPage<R> {
    pub(super) closed spec fn keys(&self) -> Seq<String> { self._original@ }

    pub(super) closed spec fn rows(&self) -> Seq<R> { self.rows@ }

    #[verifier::prophetic]
    pub(super) closed spec fn linked(&self) -> bool {
        self.rows().len() <= self.keys().len()
        && self.remaining.remaining() == self.keys().skip(self.rows().len() as int)
    }

    pub(super) fn start(keys: Vec<String>) -> (page: Self)
        ensures page.keys() == keys@, page.rows().len() == 0, page.linked(),
    {
        let original = Ghost(keys@);
        let rows = Vec::with_capacity(keys.len());
        let remaining = keys.into_iter();
        assert(keys@.skip(0) =~= keys@);
        Self { remaining, rows, _original: original }
    }

    pub(super) fn next(mut self) -> (step: PendingPageStep<R>)
        requires self.linked(),
        ensures match step {
            PendingPageStep::Complete(rows) => rows@ == self.rows() && rows.len() == self.keys().len(),
            PendingPageStep::Lookup(lookup) => lookup.waiting()
                && lookup.keys() == self.keys() && lookup.rows() == self.rows(),
        },
    {
        let ghost keys = self.keys();
        let ghost rows = self.rows();
        let ghost index = rows.len() as int;
        let ghost before = self.remaining.remaining();
        assert(before == keys.skip(index));
        if let Some(key) = self.remaining.next() {
            assert(index < keys.len());
            assert(key == keys[index]);
            assert(self.remaining.remaining() =~= keys.skip(index + 1));
            PendingPageStep::Lookup(PendingPageLookup { page: self, key })
        } else {
            assert(index == keys.len());
            PendingPageStep::Complete(self.rows)
        }
    }
}

impl<R> PendingPageLookup<R> {
    pub(super) closed spec fn keys(&self) -> Seq<String> { self.page.keys() }

    pub(super) closed spec fn rows(&self) -> Seq<R> { self.page.rows() }

    pub(super) closed spec fn key(&self) -> String { self.key }

    #[verifier::prophetic]
    pub(super) closed spec fn waiting(&self) -> bool {
        let index = self.rows().len() as int;
        index < self.keys().len() && self.key() == self.keys()[index]
        && self.page.remaining.remaining() == self.keys().skip(index + 1)
    }

    pub(super) fn decode<E, Legacy: FnOnce(&[u8]) -> Result<[u8; 16], E>>(
        self, legacy: Legacy,
    ) -> (out: Result<PendingPageReceipt<R>, E>)
        requires self.waiting(), forall|bytes: &[u8]| legacy.requires((bytes,)),
        ensures out matches Ok(receipt) ==> receipt.lookup() == self
            && forall|id: [u8; 16]|
                #[trigger] astrid_core::uuid_text::spells(id@, vstd::utf8::encode_utf8(self.key()@))
                ==> receipt.expected() == id,
    {
        let text: &str = &self.key;
        let address = PendingKey::decode(text.as_bytes(), legacy)?;
        Ok(PendingPageReceipt { lookup: self, address })
    }
}

impl<R> PendingPageReceipt<R> {
    pub(super) closed spec fn lookup(&self) -> PendingPageLookup<R> { self.lookup }

    pub(super) closed spec fn expected(&self) -> [u8; 16] { self.address.decoded() }

    pub(super) fn lookup_id(&self) -> (id: [u8; 16])
        ensures id == self.expected(),
    {
        self.address.lookup_id()
    }

    pub(super) fn accept<Id: FnOnce(&R) -> [u8; 16], Pending: FnOnce(&R) -> bool>(
        self, row: R, row_id: Id, is_pending: Pending,
    ) -> (out: Option<PendingPage<R>>)
        requires self.lookup().waiting(), row_id.requires((&row,)), is_pending.requires((&row,)),
        ensures out matches Some(page) ==> page.linked() && page.keys() == self.lookup().keys()
            && page.rows() == self.lookup().rows().push(row)
            && row_id.ensures((&row,), self.expected()) && is_pending.ensures((&row,), true),
    {
        let row = self.address.retain(row, row_id, is_pending)?;
        let mut page = self.lookup.page;
        page.rows.push(row);
        Some(page)
    }
}

/// Replay can advance only to the original signed row recorded by the intent.
pub(super) fn replay_head<I: Copy, R>(
    row: I, recorded: Option<I>, same: impl FnOnce(I, I) -> bool,
    apply: impl FnOnce(I) -> R,
) -> (head: Option<R>)
    requires forall|id: I| recorded == Some(id) ==> same.requires((row, id)),
        forall|id: I| recorded == Some(id) && same.ensures((row, id), true) ==> apply.requires((row,)),
    ensures match recorded {
        None => head.is_none(),
        Some(id) => ((head matches Some(result) && apply.ensures((row,), result))
            && same.ensures((row, id), true))
            || (head.is_none() && same.ensures((row, id), false)),
    },
{
    let id = recorded?;
    if same(row, id) { Some(apply(row)) } else { None }
}

/// Derive both head observations from the decoded intent and replay that same intent.
pub(super) fn replay_intent<'a, Intent, Id:Copy, Work, Identify, Recorded, Same, Apply>(
    intent:&'a Intent,identify:Identify,recorded:Recorded,same:Same,apply:Apply,
) -> (out:Option<Work>)
    where Identify:FnOnce(&'a Intent)->Id, Recorded:FnOnce(&'a Intent)->Option<Id>,
        Same:FnOnce(Id,Id)->bool, Apply:FnOnce(&'a Intent,Id)->Work,
    requires identify.requires((intent,)),recorded.requires((intent,)),
        forall|row:Id,head:Id| #[trigger] identify.ensures((intent,),row)
            && #[trigger] recorded.ensures((intent,),Some(head)) ==> same.requires((row,head)),
        forall|row:Id,head:Id| #[trigger] identify.ensures((intent,),row)
            && #[trigger] recorded.ensures((intent,),Some(head))
            && #[trigger] same.ensures((row,head),true) ==> apply.requires((intent,row)),
    ensures exists|row:Id,head:Option<Id>| #[trigger] identify.ensures((intent,),row)
        && #[trigger] recorded.ensures((intent,),head)
        && match out {
            None => head.is_none() || (head matches Some(id) && same.ensures((row,id),false)),
            Some(work) => head matches Some(id) && same.ensures((row,id),true) && apply.ensures((intent,row),work),
        },
{
    let row = identify(intent);
    let head = recorded(intent);
    replay_head(row,head,same,|selected:Id| -> (work:Work)
        requires selected == row, apply.requires((intent,selected)),
        ensures apply.ensures((intent,selected),work),
    { apply(intent,selected) })
}

/// Derive the stored key and encoded value from the same signed row.
pub(super) fn encode_row<R, K, V, E, Key, Encode>(
    row: &R, key: Key, encode: Encode,
) -> (stored: Result<(K, V), E>)
    where Key: FnOnce(&R) -> K, Encode: FnOnce(&R) -> Result<V,E>,
    requires key.requires((row,)), encode.requires((row,)),
    ensures match stored {
        Ok((k,v)) => key.ensures((row,), k) && encode.ensures((row,), Ok(v)),
        Err(e) => encode.ensures((row,), Err(e)),
    },
{
    let value = encode(row)?;
    Ok((key(row), value))
}

/// A legacy rebuild may apply only the row returned by the addressed lookup.
pub(super) fn apply_legacy_pending_row<R,E,W,Apply:FnOnce(R)->W>(
    found:Result<Option<R>,E>,apply:Apply,
) -> (out:Result<Option<W>,E>)
    requires found matches Ok(Some(row)) ==> apply.requires((row,)),
    ensures match found {
        Err(error) => out == Err(error),
        Ok(None) => out == Ok(None),
        Ok(Some(row)) => out matches Ok(Some(work)) && apply.ensures((row,),work),
    },
{
    Ok(found?.map(apply))
}

/// Construct the next publication only after the preceding write succeeds.
pub(super) fn after_write<H, E, W, Publish>(
    head: H, written: Result<(), E>, publish: Publish,
) -> (out: Result<W, E>)
    where Publish: FnOnce(H) -> W,
    requires written.is_ok() ==> publish.requires((head,)),
    ensures match (written, out) {
        (Err(error), Err(returned)) => error == returned,
        (Ok(()), Ok(work)) => publish.ensures((head,), work),
        _ => false,
    },
{
    written?;
    Ok(publish(head))
}

/// Start publication with the exact value returned by a completed write.
pub(super) fn after_commit<R, E, W, Publish: FnOnce(R) -> W>(
    written: Result<R, E>, publish: Publish,
) -> (out: Result<W, E>)
    requires written matches Ok(row) ==> publish.requires((row,)),
    ensures match (written, out) {
        (Err(error), Err(returned)) => error == returned,
        (Ok(row), Ok(work)) => publish.ensures((row,), work),
        _ => false,
    },
{
    let row = written?;
    Ok(publish(row))
}

/// Construct the marker only after the conditional head write succeeds.
pub(super) fn after_head_swap<K, E, W, Conflict: FnOnce() -> E, Mark: FnOnce(K) -> W>(
    key: K, swapped: Result<bool, E>, conflict: Conflict, mark: Mark,
) -> (out: Result<W, E>)
    requires swapped == Ok(false) ==> conflict.requires(()),
        swapped == Ok(true) ==> mark.requires((key,)),
    ensures match (swapped, out) {
        (Err(error), Err(returned)) => error == returned,
        (Ok(false), Err(returned)) => conflict.ensures((), returned),
        (Ok(true), Ok(work)) => mark.ensures((key,), work),
        _ => false,
    },
{
    if !swapped? {
        return Err(conflict());
    }
    Ok(mark(key))
}

/// Decode the exact bytes returned by the intent read, if any.
pub(super) fn decode_intent<R, E, Decode: FnOnce(&Vec<u8>) -> Result<R, E>>(
    bytes: Option<Vec<u8>>, decode: Decode,
) -> (out: Result<Option<R>, E>)
    requires bytes matches Some(bytes) ==> decode.requires((&bytes,)),
    ensures match (bytes, out) {
        (None, Ok(None)) => true,
        (Some(bytes), Ok(Some(row))) => decode.ensures((&bytes,), Ok(row)),
        (Some(bytes), Err(error)) => decode.ensures((&bytes,), Err(error)),
        _ => false,
    },
{
    match bytes {
        Some(bytes) => Ok(Some(decode(&bytes)?)),
        None => Ok(None),
    }
}

/// Preserve the outcome of the addressed read through error translation and decoding.
pub(super) fn decode_intent_read<R, S, E, Map, Decode>(
    read: Result<Option<Vec<u8>>, S>, map: Map, decode: Decode,
) -> (out: Result<Option<R>, E>)
    where Map: FnOnce(S) -> E, Decode: FnOnce(&Vec<u8>) -> Result<R, E>,
    requires
        read matches Err(error) ==> map.requires((error,)),
        read matches Ok(Some(bytes)) ==> decode.requires((&bytes,)),
    ensures match read {
        Err(error) => out matches Err(mapped) && map.ensures((error,), mapped),
        Ok(None) => out == Ok(None),
        Ok(Some(bytes)) => match out {
            Ok(Some(row)) => decode.ensures((&bytes,), Ok(row)),
            Err(error) => decode.ensures((&bytes,), Err(error)),
            Ok(None) => false,
        },
    },
{
    match read {
        Ok(bytes) => decode_intent(bytes, decode),
        Err(error) => Err(map(error)),
    }
}

/// A decoded append intent retained while the asynchronous projection is replayed.
pub(super) struct RecoveredIntent<R>(R);

impl<R> RecoveredIntent<R> {
    pub(super) closed spec fn row(&self) -> R { self.0 }

    pub(super) fn intent(&self) -> (row:&R)
        ensures *row == self.row(),
    { &self.0 }

    pub(super) fn start<'a,Id:Copy,Work,Identify,Recorded,Same,Apply>(
        &'a self,identify:Identify,recorded:Recorded,same:Same,apply:Apply,
    ) -> (out:Option<Work>)
        where Identify:FnOnce(&'a R)->Id, Recorded:FnOnce(&'a R)->Option<Id>,
            Same:FnOnce(Id,Id)->bool, Apply:FnOnce(&'a R,Id)->Work,
        requires forall|intent:&'a R| *intent == self.row() ==>
            identify.requires((intent,)) && recorded.requires((intent,)),
            forall|intent:&'a R,row:Id,head:Id| *intent == self.row()
                && #[trigger] identify.ensures((intent,),row)
                && #[trigger] recorded.ensures((intent,),Some(head)) ==> same.requires((row,head)),
            forall|intent:&'a R,row:Id,head:Id| *intent == self.row()
                && #[trigger] identify.ensures((intent,),row)
                && #[trigger] recorded.ensures((intent,),Some(head))
                && #[trigger] same.ensures((row,head),true) ==> apply.requires((intent,row)),
        ensures exists|intent:&'a R,row:Id,head:Option<Id>|
            #![trigger identify.ensures((intent,),row), recorded.ensures((intent,),head)]
            *intent == self.row() && identify.ensures((intent,),row)
            && recorded.ensures((intent,),head)
            && match out {
                None => head.is_none() || (head matches Some(id) && same.ensures((row,id),false)),
                Some(work) => head matches Some(id) && same.ensures((row,id),true)
                    && apply.ensures((intent,row),work),
            },
    {
        replay_intent(self.intent(),identify,recorded,same,apply)
    }
}

pub(super) fn decode_for_replay<R,S,E,Map,Decode>(
    read:Result<Option<Vec<u8>>,S>,map:Map,decode:Decode,
) -> (out:Result<Option<RecoveredIntent<R>>,E>)
    where Map:FnOnce(S)->E, Decode:FnOnce(&Vec<u8>)->Result<R,E>,
    requires read matches Err(error) ==> map.requires((error,)),
        read matches Ok(Some(bytes)) ==> decode.requires((&bytes,)),
    ensures match read {
        Err(error) => out matches Err(mapped) && map.ensures((error,),mapped),
        Ok(None) => out == Ok(None),
        Ok(Some(bytes)) => match out {
            Ok(Some(intent)) => decode.ensures((&bytes,),Ok(intent.row())),
            Err(error) => decode.ensures((&bytes,),Err(error)),
            Ok(None) => false,
        },
    },
{
    match decode_intent_read(read,map,decode)? {
        Some(intent) => Ok(Some(RecoveredIntent(intent))),
        None => Ok(None),
    }
}

/// Return the original page only after every entry passes validation.
pub(crate) fn validate_pending_page<R,E,Check>(
    entries:Vec<R>,check:Check,
) -> (out:Result<Vec<R>,E>)
    where Check:Fn(&R)->Result<(),E>,
    requires forall|entry:&R| entries@.contains(*entry) ==> #[trigger] check.requires((entry,)),
    ensures match out {
        Ok(ready) => ready == entries && forall|i:int| 0 <= i < entries.len()
            ==> #[trigger] check.ensures((&entries@[i],),Ok(())),
        Err(error) => exists|i:int| 0 <= i < entries.len()
            && #[trigger] check.ensures((&entries@[i],),Err(error)),
    },
{
    let mut index = 0;
    while index < entries.len()
        invariant
            index <= entries.len(),
            forall|i:int| 0 <= i < index ==> #[trigger] check.ensures((&entries@[i],),Ok(())),
            forall|entry:&R| entries@.contains(*entry) ==> #[trigger] check.requires((entry,)),
        decreases entries.len() - index,
    {
        let entry = &entries[index];
        assert(entries@.contains(*entry));
        check(entry)?;
        index = index.saturating_add(1);
    }
    Ok(entries)
}

/// Missing metadata requires a rebuild. A recognized version is already usable.
pub(super) fn pending_index_ready<E,Unsupported>(
    version:Option<Vec<u8>>,supported:u8,unsupported:Unsupported,
) -> (out:Result<bool,E>)
    where Unsupported:FnOnce()->E,
    requires version matches Some(bytes) && bytes@ != seq![supported] ==> unsupported.requires(()),
    ensures match version {
        None => out == Ok(false),
        Some(bytes) => if bytes@ == seq![supported] { out == Ok(true) }
            else { out matches Err(error) && unsupported.ensures((),error) },
    },
{
    match version {
        None => Ok(false),
        Some(bytes) => {
            let matches_version = bytes.len() == 1 && bytes[0] == supported;
            proof {
                if matches_version {
                    assert(bytes@ =~= seq![supported]);
                }
            }
            if matches_version { Ok(true) } else { Err(unsupported()) }
        },
    }
}

/// Bind an index update to the row whose cursor may advance after that update.
pub(super) fn pending_rebuild_row<C,R,W,Apply:FnOnce(R)->W>(
    row:(C,R),apply:Apply,
) -> (out:(C,W))
    requires apply.requires((row.1,)),
    ensures out.0 == row.0 && apply.ensures((row.1,),out.1),
{
    (row.0,apply(row.1))
}

/// Load a rebuild page with the selected session and exclusive cursor.
pub(super) fn pending_rebuild_read<S,C,W,Read:FnOnce(S,Option<C>)->W>(
    session:S,cursor:Option<C>,read:Read,
) -> (out:W)
    requires read.requires((session,cursor)),
    ensures read.ensures((session,cursor),out),
{
    read(session,cursor)
}

/// A row already replayed through the legacy index has no second update.
pub(super) fn pending_rebuild_unseen<C,R,Seen:FnOnce(&R)->bool>(
    row:(C,R),seen:Seen,
) -> (out:(C,Option<R>))
    requires seen.requires((&row.1,)),
    ensures out.0 == row.0,
        match out.1 {
            Some(entry) => entry == row.1 && seen.ensures((&row.1,),false),
            None => seen.ensures((&row.1,),true),
        },
{
    let (cursor,entry) = row;
    let update = if seen(&entry) { None } else { Some(entry) };
    (cursor,update)
}

/// Advance to the row's cursor only when its index update succeeds.
pub(super) fn pending_rebuild_cursor<C,E>(
    cursor:C,applied:Result<(),E>,
) -> (out:Result<Option<C>,E>)
    ensures out == match applied { Ok(()) => Ok(Some(cursor)), Err(error) => Err(error) },
{
    applied?;
    Ok(Some(cursor))
}

/// Publish the index version only after the rebuild completes.
pub(super) fn publish_pending_version<'a,E,W,Write>(
    rebuilt:Result<(),E>,namespace:&'a str,key:&'a str,version:u8,write:Write,
) -> (out:Result<W,E>)
    where Write:FnOnce(&'a str,&'a str,u8)->W,
    requires rebuilt.is_ok() ==> write.requires((namespace,key,version)),
    ensures match rebuilt {
        Err(error) => out == Err(error),
        Ok(()) => out matches Ok(work) && write.ensures((namespace,key,version),work),
    },
{
    rebuilt?;
    Ok(write(namespace,key,version))
}

/// Pass the exact namespace and key to the intent storage adapter.
pub(super) fn intent_address<'a, W, Observe: FnOnce(&'a str, &'a str) -> W>(
    namespace: &'a str, key: &'a str, observe: Observe,
) -> (work: W)
    requires observe.requires((namespace, key)),
    ensures observe.ensures((namespace, key), work),
{
    observe(namespace, key)
}

/// Build the intent write from the bytes encoded from this same row.
pub(super) fn write_intent<'a, R, B, W, E, Encode, Write>(
    namespace: &'a str, key: &'a str, row: &R, encode: Encode, write: Write,
) -> (out: Result<W, E>)
    where Encode: FnOnce(&R) -> Result<B, E>, Write: FnOnce(&'a str, &'a str, B) -> W,
    requires encode.requires((row,)),
        forall|bytes: B| #[trigger] encode.ensures((row,), Ok(bytes))
            ==> write.requires((namespace, key, bytes)),
    ensures match out {
        Ok(work) => exists|bytes: B| #[trigger] encode.ensures((row,), Ok(bytes))
            && write.ensures((namespace, key, bytes), work),
        Err(error) => encode.ensures((row,), Err(error)),
    },
{
    let bytes = encode(row)?;
    let work = intent_address(namespace, key, |ns: &'a str, at: &'a str| -> (out: W)
        requires ns == namespace, at == key, write.requires((namespace, key, bytes)),
        ensures write.ensures((ns, at, bytes), out),
    { write(ns, at, bytes) });
    Ok(work)
}

}
