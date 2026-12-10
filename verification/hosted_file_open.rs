//! Compose the guest file policy, retained access and native open options.
use crate::file_access::{Access,Policy};
use crate::open_options::{Options,open_with};
use crate::host_address::{retain,Address};
use crate::mount_selection::VfsTarget;
use std::{collections::HashMap,sync::Arc};
use vstd::prelude::*;

verus! {
// The host stubs cannot return an opened resource or positional result.
fn unsupported_guest_file_operation_refuses<R>(
    operation: crate::guest_file_refusal::Unsupported,
) -> (result: Result<R, (u64, &'static str)>)
    ensures result.is_err(),
{
    crate::guest_file_refusal::refuse_with(operation,
        |reason: &'static str| -> (error: (u64, &'static str))
            ensures error == (1,reason)
        { (1,reason) })
}

// Follow principal policy, mount selection and device admission into the
// exact existence callback. The production adapter holds both guards.
fn guest_existence_uses_admitted_mount(
    mounts: (Option<u64>, Option<u64>, Option<u64>), target: VfsTarget,
    gate_path: u64, path: u64, principal: Result<u64, u8>, device: Result<u64, u8>,
    observed: Result<bool, u8>, missing: u8,
) -> (result: Result<(u64, u64, bool), u8>)
    ensures result == match principal {
        Err(error) => Err(error),
        Ok(principal_guard) => if (match target {
            VfsTarget::Workspace => mounts.0, VfsTarget::Home => mounts.1, VfsTarget::Tmp => mounts.2,
        }).is_none() { Err(missing) } else {
            match device {
                Err(error) => Err(error),
                Ok(device_guard) => Ok((principal_guard, device_guard, observed == Ok(true))),
            }
        },
    },
{
    let ((principal_guard, probe), mount, relative) = target.admitted(
        gate_path, path, mounts, missing,
        |gate: u64| -> (admission: Result<(u64, Access<u64>), u8>)
            requires gate == gate_path
            ensures admission == match principal {
                Err(error) => Err(error), Ok(guard) => Ok((guard, Access::<u64>::Probe)),
            }
        {
            Access::<u64>::Probe.authorize(gate,
                |policy: Policy, spelling: u64| -> (out: Result<u64, u8>)
                    requires policy == Policy::Read, spelling == gate_path
                    ensures out == principal
                { principal },
            )
        },
    )?;
    let (device_guard, native) = crate::file_access::admit_device_operation(
        device, (mount, relative),
        |(dir, address): (u64, u64)| -> (result: Result<bool, u8>)
            requires dir == mount, address == relative
            ensures result == observed
        {
            probe.probe(dir, address,
                |selected: u64, address: u64| -> (result: Result<bool, u8>)
                    requires address == path,
                        match target { VfsTarget::Workspace => mounts.0 == Some(selected),
                            VfsTarget::Home => mounts.1 == Some(selected), VfsTarget::Tmp => mounts.2 == Some(selected) },
                    ensures result == observed
                { observed },
            ).unwrap()
        },
    )?;
    Ok((principal_guard, device_guard, crate::file_access::disclose_existence(native)))
}

// A probe retains the admitted address and forwards only that native result
// to the metadata or enumeration projection.
fn guest_probe_projects_admitted_observation<P, T, R, E, Query, Project>(
    mount: u64, relative: P, query: Query, project: Project,
) -> (result: Result<R,E>)
    where Query: FnOnce(u64,P) -> Result<T,E>, Project: FnOnce(T) -> R,
    requires query.requires((mount,relative)),
        forall|value:T| query.ensures((mount,relative),Ok(value)) ==> project.requires((value,)),
    ensures match result {
        Err(error) => query.ensures((mount,relative), Err(error)),
        Ok(mapped) => exists|value:T| #[trigger] query.ensures((mount,relative),Ok(value))
            && project.ensures((value,),mapped),
    },
{
    let observed = Access::<u64>::Probe.probe(mount,relative,query).unwrap();
    crate::file_access::project_probe(observed, project)
}

// A device refusal cannot yield a dispatch, and an admitted dispatch
// retains the exact guard and original backend observation.
fn device_admits_guest_fs_probe<E>(
    admission: Result<u64, E>, mount: u64, path: u64,
    observed: Result<(u64, u64), E>,
) -> (dispatch: Result<(u64, Result<(u64, u64), E>), E>)
    ensures match admission {
        Err(error) => dispatch == Err(error),
        Ok(guard) => dispatch == Ok((guard, observed)),
    },
{
    crate::file_access::admit_device_operation(
        admission, (mount, path),
        |(dir, relative): (u64, u64)| -> (result: Result<(u64, u64), E>)
            requires (dir, relative) == (mount, path)
            ensures result == observed
        {
            crate::file_access::Access::<u64>::Probe.probe(
                dir, relative,
                |dir: u64, relative: u64| -> (result: Result<(u64, u64), E>)
                    requires dir == mount, relative == path
                    ensures result == observed
                { observed },
            ).unwrap()
        },
    )
}

fn guest_stat_preserves_metadata_fields<P,E>(
    mount: u64, relative: P, observed: Result<(bool, bool, u64, u64), E>,
) -> (out: Result<crate::file_access::GuestFileStat, E>)
    ensures match observed {
        Err(error) => out == Err(error),
        Ok((dir, file, size, time)) => out matches Ok(fields)
            && (fields.kind is Directory) == dir && (fields.kind is Regular) == (!dir && file)
            && fields.size == size && fields.mode == 0
            && fields.modified == Some((time as i64, 0u32))
            && fields.created.is_none() && fields.accessed.is_none(),
    },
{
    use crate::file_access::{guest_file_stat, GuestFileStat};
    guest_probe_projects_admitted_observation(
        mount, relative,
        |dir: u64, path: P| -> (result: Result<(bool,bool,u64,u64),E>)
            requires dir == mount, path == relative
            ensures result == observed
        { observed },
        |(dir, file, size, time): (bool, bool, u64, u64)| -> (fields: GuestFileStat)
            ensures (fields.kind is Directory) == dir, (fields.kind is Regular) == (!dir && file),
                fields.size == size, fields.mode == 0, fields.modified == Some((time as i64, 0u32)),
                fields.created.is_none(), fields.accessed.is_none()
        { guest_file_stat(dir, file, size, time) },
    )
}

// Carry the device admission through the metadata response at the admitted
// target, retaining both the guard and the native error or projected fields.
fn device_admitted_stat_preserves_native_metadata<D, E>(
    device: Result<u64, D>, target: (u64, u64), observed: Result<(bool, bool, u64, u64), E>,
) -> (result: Result<(u64, Result<crate::file_access::GuestFileStat, E>), D>)
    ensures match device {
        Err(error) => result == Err(error),
        Ok(guard) => result matches Ok((held, stat)) && held == guard && match observed {
            Err(error) => stat == Err(error),
            Ok((dir, file, size, time)) => stat matches Ok(fields)
                && (fields.kind is Directory) == dir && (fields.kind is Regular) == (!dir && file)
                && fields.size == size && fields.mode == 0
                && fields.modified == Some((time as i64, 0u32))
                && fields.created.is_none() && fields.accessed.is_none(),
        },
    },
{
    use crate::file_access::GuestFileStat;
    crate::file_access::admit_device_operation(device, target,
        |selected: (u64, u64)| -> (stat: Result<GuestFileStat, E>)
            requires selected == target
            ensures match observed {
                Err(error) => stat == Err(error),
                Ok((dir, file, size, time)) => stat matches Ok(fields)
                    && (fields.kind is Directory) == dir && (fields.kind is Regular) == (!dir && file)
                    && fields.size == size && fields.mode == 0
                    && fields.modified == Some((time as i64, 0u32))
                    && fields.created.is_none() && fields.accessed.is_none(),
            },
        { guest_stat_preserves_metadata_fields(selected.0, selected.1, observed) },
    )
}

// Connect the captured native address to the guest response inside the
// admitted device dispatch. The OS observations remain callback inputs.
fn device_admitted_native_stat_preserves_metadata<E>(
    device: Result<u64,u8>, directory: Arc<u64>, relative: &str, is_root: bool,
    root: Result<(bool,bool,u64,Option<u64>),E>,
    entry: Result<(bool,bool,u64,Option<u64>),E>,
) -> (out: Result<(u64,Result<crate::file_access::GuestFileStat,E>),u8>)
    ensures match device {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok((held, stat)) && held == guard
            && match if is_root { root } else { entry } {
                Err(error) => stat == Err(error),
                Ok((dir,file,size,time)) => stat matches Ok(fields)
                    && (fields.kind is Directory) == dir && (fields.kind is Regular) == (!dir && file)
                    && fields.size == size && fields.mode == 0
                    && fields.modified == Some(((match time { Some(seconds) => seconds, None => 0 }) as i64, 0u32))
                    && fields.created.is_none() && fields.accessed.is_none(),
            },
    },
{
    use crate::file_access::{admit_device_operation,GuestFileStat};
    use crate::hosted_vfs_address::captured_stat_projects_observed_metadata;
    admit_device_operation(device, (directory,relative),
        |(selected, path): (Arc<u64>, &str)| -> (stat: Result<GuestFileStat,E>)
            requires selected == directory, path == relative
            ensures match if is_root { root } else { entry } {
                Err(error) => stat == Err(error),
                Ok((dir,file,size,time)) => stat matches Ok(fields)
                    && (fields.kind is Directory) == dir && (fields.kind is Regular) == (!dir && file)
                    && fields.size == size && fields.mode == 0
                    && fields.modified == Some(((match time { Some(seconds) => seconds, None => 0 }) as i64, 0u32))
                    && fields.created.is_none() && fields.accessed.is_none(),
            },
        {
            let mount = *selected;
            let observed = captured_stat_projects_observed_metadata(selected,path,is_root,root,entry);
            guest_stat_preserves_metadata_fields(mount,path,observed)
        },
    )
}

// Compose the stat observation with the error classification used by the
// host adapter. Device and backend refusals retain their distinct origins.
fn guest_stat_preserves_refusal_class(
    device: Result<u64,u8>, directory: Arc<u64>, relative: &str, is_root: bool,
    root: Result<(bool,bool,u64,Option<u64>),crate::file_access::BackendFailure<u64>>,
    entry: Result<(bool,bool,u64,Option<u64>),crate::file_access::BackendFailure<u64>>,
) -> (out: Result<(u64, Option<crate::file_access::GuestFailure<u64>>), u8>)
    ensures match device {
        Err(error) => out == Err(error),
        Ok(guard) => out == Ok((guard, match if is_root { root } else { entry } {
            Ok(_) => None,
            Err(failure) => Some(match failure {
                crate::file_access::BackendFailure::NotFound => crate::file_access::GuestFailure::NotFound,
                crate::file_access::BackendFailure::PermissionDenied => crate::file_access::GuestFailure::Access,
                crate::file_access::BackendFailure::SandboxViolation => crate::file_access::GuestFailure::BoundaryEscape,
                crate::file_access::BackendFailure::InvalidHandle => crate::file_access::GuestFailure::InvalidPath,
                crate::file_access::BackendFailure::Other(message) => crate::file_access::GuestFailure::Unknown(message),
            }),
        })),
    },
{
    let (guard, stat) =
        device_admitted_native_stat_preserves_metadata(device,directory,relative,is_root,root,entry)?;
    Ok((guard, match stat {
        Ok(_) => None,
        Err(failure) => Some(failure.classify()),
    }))
}

fn guest_readdir_preserves_backend_name_order<E>(
    mount: u64, relative: u64, observed: Result<Vec<String>, E>,
) -> (out: Result<Vec<String>, E>)
    ensures match observed {
        Err(error) => out == Err(error),
        Ok(entries) => out matches Ok(names) && names@.len() == entries@.len()
            && forall|i: int| 0 <= i < names@.len() ==> (#[trigger] names@[i])@ == entries@[i]@,
    },
{
    guest_probe_projects_admitted_observation(
        mount, relative,
        |dir: u64, path: u64| -> (result: Result<Vec<String>,E>)
            requires dir == mount, path == relative
            ensures result == observed
        { observed },
        |entries: Vec<String>| -> (names: Vec<String>)
            ensures names@.len() == entries@.len()
                && forall|i: int| 0 <= i < names@.len() ==> (#[trigger] names@[i])@ == entries@[i]@
        {
            crate::file_access::directory_names(entries,
                |entry: String| -> (name: String) ensures name == entry { entry })
        },
    )
}

// Compose device admission with the native directory observation and
// projection of every returned name from that exact admitted target.
fn device_admitted_readdir_preserves_native_names<E>(
    device: Result<u64, E>, target: (u64, u64), observed: Result<Vec<String>, E>,
) -> (result: Result<(u64, Result<Vec<String>, E>), E>)
    ensures match device {
        Err(error) => result == Err(error),
        Ok(guard) => result matches Ok((held, names)) && held == guard && match observed {
            Err(error) => names == Err(error),
            Ok(entries) => names matches Ok(projected) && projected@.len() == entries@.len()
                && forall|i: int| 0 <= i < projected@.len() ==> (#[trigger] projected@[i])@ == entries@[i]@,
        },
    },
{
    crate::file_access::admit_device_operation(device, target,
        |selected: (u64, u64)| -> (names: Result<Vec<String>, E>)
            requires selected == target
            ensures match observed {
                Err(error) => names == Err(error),
                Ok(entries) => names matches Ok(projected) && projected@.len() == entries@.len()
                    && forall|i: int| 0 <= i < projected@.len() ==> (#[trigger] projected@[i])@ == entries@[i]@,
            },
        { guest_readdir_preserves_backend_name_order(selected.0, selected.1, observed) },
    )
}

// The backend adapter receives the admitted address and the operation for its access.
fn guest_path_mutation_preserves_admitted_operation(
    access: Access<u64>, mount: u64, relative: u64, mkdir_result: u8, unlink_result: u8,
) -> (out: Option<u8>)
    ensures out == match access {
        Access::Write(_) => Some(mkdir_result),
        Access::Delete => Some(unlink_result),
        _ => None,
    },
{
    use crate::file_access::PathMutation;
    access.mutate(mount, relative,
        |dir: u64, path: u64, mutation: PathMutation| -> (result: u8)
            requires dir == mount, path == relative
            ensures result == if mutation is Mkdir { mkdir_result } else { unlink_result }
        {
            match mutation { PathMutation::Mkdir => mkdir_result, PathMutation::Unlink => unlink_result }
        },
    )
}

// Compose the audit and device gates with the delete-only native dispatch.
fn guest_unlink_only_reaches_the_admitted_delete(
    target: (u64, u64), audit: Result<(), u8>, device: Result<u64, u8>,
    removed: Result<(), u8>,
) -> (outcome: Result<(u64, (u64, u64), Result<(), u8>), u8>)
    ensures outcome == match audit {
        Err(error) => Err(error),
        Ok(()) => match device {
            Err(error) => Err(error),
            Ok(guard) => Ok((guard, target, removed)),
        },
    },
{
    use crate::file_access::{admit_audited_target, admit_device_operation, PathMutation};
    let audited = admit_audited_target(audit, target)?;
    let (guard, (actual, result)) = admit_device_operation(device, audited,
        |selected: (u64, u64)| -> (effect: ((u64, u64), Result<(), u8>))
            requires selected == target
            ensures effect == (target, removed)
        {
            Access::<u64>::Delete.mutate(selected.0, selected.1,
                |mount: u64, path: u64, operation: PathMutation|
                    -> (effect: ((u64, u64), Result<(), u8>))
                    requires (mount, path) == target, operation is Unlink
                    ensures effect == (target, removed)
                { ((mount, path), removed) },
            ).unwrap()
        },
    )?;
    Ok((guard, actual, result))
}

// A missing required parent withholds the exact audited mount and path
// before device admission can produce a create dispatch.
fn strict_guest_mkdir_requires_its_parent(
    target: (u64, u64), audit: Result<(), u8>, parent_exists: Option<bool>,
    device: Result<u64, u8>, missing: u8,
) -> (dispatch: Result<(u64, (u64, u64)), u8>)
    ensures dispatch == match audit {
        Err(error) => Err(error),
        Ok(()) => if parent_exists == Some(false) { Err(missing) } else {
            match device { Err(error) => Err(error), Ok(guard) => Ok((guard, target)) }
        },
    },
{
    use crate::file_access::{admit_audited_target, admit_device_operation, admit_mkdir_parent};
    let audited = admit_audited_target(audit, target)?;
    let selected = admit_mkdir_parent(audited, parent_exists, missing)?;
    admit_device_operation(device, selected,
        |actual: (u64, u64)| -> (directory: (u64, u64))
            requires actual == target
            ensures directory == target
        { actual },
    )
}

// The parent adapter accepts only a positive native existence observation.
fn strict_guest_mkdir_requires_positive_native_parent_observation<E>(
    target: (u64, u64), observed: Option<Result<bool, E>>, missing: u8,
) -> (admitted: Result<(u64, u64), u8>)
    ensures admitted == match observed {
        None | Some(Ok(true)) => Ok(target),
        _ => Err(missing),
    },
{
    use crate::file_access::{admit_mkdir_parent, disclose_existence};
    let parent_exists = match observed {
        None => None,
        Some(result) => Some(disclose_existence(result)),
    };
    admit_mkdir_parent(target, parent_exists, missing)
}

// A small stat result does not authorize disclosing a subsequently larger buffer.
fn guest_read_requires_both_sizes_to_fit(stat: u64, returned: u64, maximum: u64) -> (fits: bool)
    ensures fits == (stat <= maximum && returned <= maximum),
{
    use crate::file_access::fits_guest_read;
    fits_guest_read(stat, maximum) && fits_guest_read(returned, maximum)
}

// Compose the metadata limit with the production disclosure of the exact buffer.
fn guest_read_discloses_only_the_bounded_native_bytes(
    stat: u64, observed: Result<Vec<u8>, u8>, maximum: u64, too_large: u8,
) -> (result: Result<Vec<u8>, u8>)
    ensures result == if stat > maximum { Err(too_large) } else {
        match observed {
            Err(error) => Err(error),
            Ok(bytes) => if bytes@.len() <= maximum { Ok(bytes) } else { Err(too_large) },
        }
    },
{
    use crate::file_access::{disclose_guest_read, fits_guest_read};
    let backend = if fits_guest_read(stat, maximum) {
        match observed { Ok(bytes) => Ok(Some(bytes)), Err(error) => Err(error) }
    } else {
        Ok(None)
    };
    disclose_guest_read(backend, maximum, || -> (error: u8) ensures error == too_large { too_large })
}

fn guest_write_success_requires_native_write_and_close<E>(
    written: Result<(), E>, closed: Result<(), E>,
) -> (result: Result<(), E>)
    ensures result.is_ok() == (written.is_ok() && closed.is_ok()),
        written matches Err(error) ==> result == Err(error),
        written.is_ok() ==> (closed matches Err(error) ==> result == Err(error)),
{
    crate::file_access::write_completion(written, closed)
}

fn guest_write_binds_audit_digest_to_bytes<'a>(bytes: &'a [u8])
    -> (payload: crate::file_access::WritePayload<'a, usize>)
    ensures payload.bytes == bytes, payload.digest == bytes@.len(),
{
    crate::file_access::bind_write_payload(bytes,
        |input: &'a [u8]| -> (digest: usize)
            requires input == bytes
            ensures digest == input@.len()
        { input.len() },
    )
}

// The dispatched effect binds the post-admission mount, audited bytes,
// and write/close outcome in one composition.
fn guest_write_dispatches_the_audited_bytes<'a, E>(
    target: u64, bytes: &'a [u8], audit: Result<(), E>, admitted: Result<u64, E>,
    written: Result<(), E>, closed: Result<(), E>,
) -> (result: Result<(u64, u64, &'a [u8], Result<(), E>), E>)
    ensures result == match audit {
        Err(error) => Err(error),
        Ok(()) => match admitted {
            Err(error) => Err(error),
            Ok(guard) => Ok((guard, target, bytes,
                match written { Err(error) => Err(error), Ok(()) => closed })),
        },
    },
{
    use crate::file_access::{admit_audited_target, admit_device_operation, dispatch_write_payload, write_completion};
    let payload = guest_write_binds_audit_digest_to_bytes(bytes);
    let (target, payload) = admit_audited_target(audit, (target, payload))?;
    let (guard, effect) = admit_device_operation(admitted, target,
        |selected: u64| -> (effect: (u64, &'a [u8], Result<(), E>))
            requires selected == target
            ensures effect == (target, bytes, match written { Err(error) => Err(error), Ok(()) => closed })
        {
            dispatch_write_payload(selected, payload,
                |actual: u64, content: &'a [u8]| -> (effect: (u64, &'a [u8], Result<(), E>))
                    requires actual == target, content == bytes
                    ensures effect == (target, bytes, match written { Err(error) => Err(error), Ok(()) => closed })
                { (actual, content, write_completion(written, closed)) },
            )
        },
    )?;
    Ok((guard, effect.0, effect.1, effect.2))
}

struct Flags(bool,bool,bool,bool);
impl Options for Flags {
    closed spec fn flags(&self) -> (bool,bool,bool,bool) { (self.0,self.1,self.2,self.3) }
    fn new() -> Self { Self(false,false,false,false) }
    fn read(&mut self, v:bool) { self.0 = v; }
    fn write(&mut self, v:bool) { self.1 = v; }
    fn create(&mut self, v:bool) { self.2 = v; }
    fn truncate(&mut self, v:bool) { self.3 = v; }
}

fn native<'a>(dir:u64,path:&'a str,write:bool,truncate:bool) -> (r:(u64,&'a str,Flags))
    ensures r.0 == dir, r.1 == path, r.2.flags() == (true,write,write,truncate),
{
    open_with(dir,path,write,truncate,
        |d:u64,p:&'a str,b:Flags| -> (result:(u64,&'a str,Flags)) ensures result == (d,p,b), { (d,p,b) })
}

type Table = HashMap<u64,Arc<u64>>;
type Mount<'a> = (&'a Table,u64);

fn in_table<'a>(table:&Table,key:u64,path:&'a str,w:bool,t:bool) -> (out:Option<(u64,&'a str,Flags)>)
    requires vstd::std_specs::hash::hash_map_inv(table),
    ensures out.is_some() == table@.contains_key(key),
        out matches Some(r) ==> r.0 == *table@[key] && r.1 == path && r.2.flags() == (true,w,w,t),
{
    let owner = retain(table,&key)?;
    let address = Address::new(owner,path,|p:&'a str| -> (r:&'a str) ensures r == p, { p });
    Some(address.run(|d:Arc<u64>,p:&'a str| -> (r:(u64,&'a str,Flags))
        ensures r.0 == *d && r.1 == p && r.2.flags() == (true,w,w,t), { native(*d,p,w,t) }))
}

spec fn permits(p:Policy,read:bool,write:bool,delete:bool) -> bool {
    match p { Policy::Read => read, Policy::Write => write, Policy::Delete => delete }
}

fn guest<'a>(access:Access<u64>,gate:&'a str,target:VfsTarget,mounts:[Option<Mount<'a>>;3],
    path:&'a str,read_ok:bool,write_ok:bool,delete_ok:bool)
    -> (out:Option<((Policy,&'a str),(u64,&'a str,Flags))>)
    requires forall|i:int| 0<=i<3 && (#[trigger] mounts@[i]).is_some() ==>
        vstd::std_specs::hash::hash_map_inv(mounts@[i].unwrap().0),
    ensures ({
        let i:int = match target { VfsTarget::Workspace => 0, VfsTarget::Home => 1, VfsTarget::Tmp => 2 };
        let mount = mounts@[i];
        let (table,key) = mount.unwrap();
        &&& out.is_some() == (mount.is_some() && table@.contains_key(key)
            && ((access is Read && read_ok) || (access is Write && write_ok)))
        &&& out matches Some((guard,call)) ==> guard == (if access is Write { Policy::Write } else { Policy::Read },gate)
            && call.0 == *table@[key] && call.1 == path
            && call.2.flags() == (true,access is Write,access is Write,access is Write)
    }),
{
    let check = |policy:Policy,g:&'a str| -> (v:Result<(Policy,&'a str),()>)
        ensures v == if permits(policy,read_ok,write_ok,delete_ok) { Ok((policy,g)) } else { Err(()) }, {
        if match policy { Policy::Read => read_ok, Policy::Write => write_ok, Policy::Delete => delete_ok } {
            Ok((policy,g))
        } else { Err(()) }
    };
    let Ok(((guard,retained),(table,key),relative)) = target.admitted(gate,path,(mounts[0],mounts[1],mounts[2]),(),
        |g:&'a str| -> (r:Result<((Policy,&'a str),Access<u64>),()>)
            ensures r == if permits(access.policy(),read_ok,write_ok,delete_ok) { Ok(((access.policy(),g),access)) } else { Err(()) },
        { access.authorize(g,check) }) else { return None; };
    let call = retained.open(key,relative,
        |h:u64,p:&'a str,w:bool,t:bool| -> (r:Option<(u64,&'a str,Flags)>)
            ensures r.is_some() == table@.contains_key(h),
                r matches Some(v) ==> v.0 == *table@[h] && v.1 == p && v.2.flags() == (true,w,w,t),
            { in_table(table,h,p,w,t) })??;
    Some((guard,call))
}
/// Follow a storage-backed replacement from guest dispatch to the close-time publication arguments.
/// The input path is the backend's resolved file path, after its directory lookup and join.
fn storage_replace<'a>(path:&'a str, existing:Option<u64>, content:&[u8], allowed:bool)
    -> (out:Option<(&'a str,Vec<u8>)>)
    ensures out.is_some() == allowed,
        out matches Some((target,data)) ==> target == path && data@ == content@,
{
    let access = Access::<u64>::Write(None);
    let (_,retained) = access.authorize(path,|policy:Policy,p:&'a str| -> (r:Result<(),()>)
        ensures r.is_ok() == (policy == Policy::Write && allowed), {
        if matches!(policy,Policy::Write) && allowed { Ok(()) } else { Err(()) }
    }).ok()?;
    let mut file = retained.open((),path,|_:(),p:&'a str,w:bool,t:bool| -> (r:Option<crate::storage_file::OpenFile<&'a str>>)
        ensures w && t ==> (r matches Some(f) && f.destination() == p && f.buffered().len() == 0
            && f.position() == 0 && f.can_write() && f.changed()), {
        crate::storage_file::open_at(p,existing,w,t,|_:&&str,_:u64,_:u64| -> Result<Vec<u8>,()> { Err(()) }).ok()
    })??;
    file.write_bytes(content);
    let (target,data) = file.publication()?;
    assert(data@ =~= content@);
    Some((*target,data.clone()))
}

/// Preserving opens read exactly the statted range of this path. Refusals retain their precedence.
fn storage_preserve(path:u64, existing:Option<u64>, write:bool, truncate:bool, bytes:Vec<u8>, readable:bool)
    -> (out:Result<crate::storage_file::OpenFile<u64>,crate::storage_file::OpenError<()>>)
    ensures match (existing,write,truncate) {
        (None,false,_) => out matches Err(crate::storage_file::OpenError::Missing),
        (Some(_),false,true) => out matches Err(crate::storage_file::OpenError::TruncateDenied),
        (None,true,_) | (Some(_),true,true) =>
            out matches Ok(f) && f.destination() == path && f.changed() && f.buffered().len() == 0,
        (Some(_),_,false) => if readable {
            out matches Ok(f) && f.destination() == path && f.buffered() == bytes@ && !f.changed() && f.can_write() == write
        } else { out matches Err(crate::storage_file::OpenError::Read(())) },
    },
{
    crate::storage_file::open_at(path,existing,write,truncate,
        |target:&u64,offset:u64,length:u64| -> (r:Result<Vec<u8>,()>)
            ensures r == if *target == path && offset == 0 && Some(length) == existing && readable { Ok(bytes) } else { Err(()) }, {
            if *target == path && offset == 0 && Some(length) == existing && readable { Ok(bytes) } else { Err(()) }
        })
}

/// Slot indices stand for mutex identities. The table chooses both the write and close targets.
fn storage_handles<'a>(first_key:String, other_key:String, path:&'a str, other_path:&'a str,
    bytes:&[u8]) -> (out:Option<(&'a str,Vec<u8>)>)
    requires first_key@ != other_key@,
    ensures out matches Some((target,data)) && target == path && data@ == bytes@,
{
    let mut table = crate::storage_handles::HandleTable::new();
    let mut files = [
        crate::storage_file::open_at(path,None,true,true,|_:&&str,_:u64,_:u64| -> Result<Vec<u8>,()> { Err(()) }).ok()?,
        crate::storage_file::open_at(other_path,None,true,true,|_:&&str,_:u64,_:u64| -> Result<Vec<u8>,()> { Err(()) }).ok()?,
    ];
    let first = first_key.clone();
    let other = other_key.clone();
    let ghost first_owned = first;
    let ghost other_owned = other;
    proof { table.membership(first_key@); }
    if !table.register(first,0usize) { return None; }
    proof { table.membership(other_key@); }
    if !table.register(other,1usize) { return None; }
    proof { table.registered_key(first_owned); }
    if table.register(first_key.clone(),1usize) { return None; }
    proof { table.registered_key(first_owned); }
    let slot = *table.lookup(first_key.as_str())?;
    proof { table.unique_binding(first_key@,0,slot); }
    files[slot].write_bytes(bytes);
    let ghost before = table;
    proof { table.registered_key(other_owned); }
    let other = table.retire(other_key.as_str())?;
    proof { before.retired_key(other_owned,other,&table); }
    assert(files[other as int].buffered().len() == 0);
    let ghost before = table;
    proof { table.registered_key(first_owned); }
    let slot = table.retire(first_key.as_str())?;
    proof { before.retired_key(first_owned,slot,&table); }
    if table.retire(first_key.as_str()).is_some() { return None; }
    let call = files[slot].publish(|p:&&'a str,b:&Vec<u8>| -> (r:(&'a str,Vec<u8>))
        ensures r.0 == *p && r.1@ == b@, { (*p,b.clone()) })?;
    assert(call.1@ =~= bytes@);
    Some(call)
}

/// At any table size, retiring a borrowed key returns the same slot selected for I/O.
fn retire_observed<V:Copy>(table:&mut crate::storage_handles::HandleTable<V>, key:&str)
    -> (out:(Option<V>,Option<V>))
    requires old(table).valid(),
    ensures out.0 == out.1, out.0.is_some() == old(table).has(key@),
        !final(table).has(key@), final(table).valid(),
        out.1 matches Some(v) ==> old(table).removed(key@,v,final(table)),
        out.1.is_none() ==> final(table).contents() == old(table).contents(),
{
    let observed = match table.lookup(key) { Some(slot) => Some(*slot), None => None };
    let ghost before = *table;
    let retired = table.retire(key);
    proof {
        if let (Some(a),Some(b)) = (observed,retired) { before.unique_binding(key@,a,b); }
    }
    (observed,retired)
}

#[derive(PartialEq,Eq)]
enum StoreError { Parent, Stat, Directory, Name, Put }

/// Each backend receives the checked owner, optional workspace branch, entire key and complete bytes.
fn catalog_write(owner:u64, branch:Option<u64>, path:&str, bytes:&[u8], parent_ok:bool,
    directory:Option<bool>, put_ok:bool) -> (out:Result<((u64,Option<u64>),String,Vec<u8>),StoreError>)
    ensures ({
        let valid = path@.len() != 0 && !vstd::utf8::encode_utf8(path@).contains(0u8);
        &&& out.is_ok() == (parent_ok && directory == Some(false) && valid && put_ok)
        &&& out matches Ok((destination,name,data)) ==> destination == (owner,branch) && name@ == path@ && data@ == bytes@
        &&& out matches Err(e) ==> e == if !parent_ok { StoreError::Parent } else if directory.is_none() { StoreError::Stat }
            else if directory == Some(true) { StoreError::Directory } else if !valid { StoreError::Name } else { StoreError::Put }
    }),
{
    let write = crate::replacement::prepare((owner,branch),path,bytes,
        |_:&str| -> (r:Result<(),StoreError>) ensures r == if parent_ok { Ok(()) } else { Err(StoreError::Parent) },
            { if parent_ok { Ok(()) } else { Err(StoreError::Parent) } },
        |_:&str| -> (r:Result<bool,StoreError>) ensures r == match directory { Some(v) => Ok(v), None => Err(StoreError::Stat) },
            { directory.ok_or(StoreError::Stat) },
        |p:&str| -> (r:Result<crate::content_name::ContentName,StoreError>)
            ensures r.is_ok() == (p@.len() != 0 && !vstd::utf8::encode_utf8(p@).contains(0u8)),
                r matches Ok(n) ==> n.spelling() == p@, r.is_err() ==> r == Err(StoreError::Name),
            { match crate::ContentName::from_path(p) {
                Ok(n) => Ok(n), Err(_) => Err(StoreError::Name)
            } },
        |_:&str| -> (e:StoreError) ensures e == StoreError::Directory, { StoreError::Directory })?;
    write.submit(|d:(u64,Option<u64>),name:crate::content_name::ContentName,data:&[u8]|
        -> (r:Result<((u64,Option<u64>),String,Vec<u8>),StoreError>)
        ensures r.is_ok() == put_ok, r matches Ok((dd,n,b)) ==> dd == d && n@ == name.spelling() && b@ == data@,
            r.is_err() ==> r == Err(StoreError::Put), {
        if !put_ok { return Err(StoreError::Put); }
        let mut copy = Vec::new();
        copy.extend_from_slice(data);
        assert(copy@ =~= data@);
        Ok((d,name.into_inner(),copy))
    })
}

/// A close-time replacement under a selected directory delivers the joined key to its owner or branch.
fn joined_publication(owner:u64, branch:Option<u64>, base:&str, relative:String, content:&[u8])
    -> (out:Option<((u64,Option<u64>),String,Vec<u8>)>)
    ensures ({
        let key = if base@.len() == 0 { relative@ } else if relative@.len() == 0 { base@ }
            else { base@.push('/') + relative@ };
        &&& out.is_some() == (key.len() != 0 && !vstd::utf8::encode_utf8(key).contains(0u8))
        &&& out matches Some((destination,name,data)) ==> destination == (owner,branch) && name@ == key && data@ == content@
    }),
{
    let path = crate::path_validation::join(base,relative);
    let mut file = crate::storage_file::open_at(path,None,true,true,
        |_:&String,_:u64,_:u64| -> Result<Vec<u8>,()> { Err(()) }).ok()?;
    file.write_bytes(content);
    assert(file.buffered() =~= content@);
    file.publish(|p:&String,b:&Vec<u8>| -> (r:Option<((u64,Option<u64>),String,Vec<u8>)>)
        ensures r.is_some() == (p@.len() != 0 && !vstd::utf8::encode_utf8(p@).contains(0u8)),
            r matches Some((d,n,v)) ==> d == (owner,branch) && n@ == p@ && v@ == b@,
        { catalog_write(owner,branch,p.as_str(),b.as_slice(),true,Some(false),true).ok() })?
}

}
