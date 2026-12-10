//! Retain the access that passed policy and derive file-open permissions from it.
use vstd::prelude::*;

verus! {
#[derive(Clone,Copy)]
pub(super) enum Access<H> { Probe, Read, Write(Option<H>), Delete }

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Policy { Read, Write, Delete }

pub(super) enum PathMutation { Mkdir, Unlink }

impl<H> Access<H> {
    pub(super) open spec fn policy(&self) -> Policy {
        match self { Self::Probe | Self::Read => Policy::Read, Self::Write(_) => Policy::Write, Self::Delete => Policy::Delete }
    }

    pub(super) fn authorize<K,G,E,F:FnOnce(Policy,K)->Result<G,E>>(self, path:K, check:F)
        -> (result:Result<(G,Self),E>)
        requires check.requires((self.policy(),path)),
        ensures match result {
            Ok((guard,access)) => access == self && check.ensures((self.policy(),path),Ok(guard)),
            Err(e) => check.ensures((self.policy(),path),Err(e)),
        },
    {
        let policy = match &self { Self::Probe | Self::Read => Policy::Read,
            Self::Write(_) => Policy::Write, Self::Delete => Policy::Delete };
        let guard = check(policy,path)?;
        Ok((guard,self))
    }

    pub(super) fn open<D,P,R,F:FnOnce(D,P,bool,bool)->R>(&self, dir:D, path:P, apply:F) -> (out:Option<R>)
        requires
            self is Read ==> apply.requires((dir,path,false,false)),
            self is Write ==> apply.requires((dir,path,true,true)),
        ensures out.is_some() == (self is Read || self is Write),
            out matches Some(r) ==> apply.ensures((dir,path,self is Write,self is Write),r),
    {
        let write = match self { Self::Read => false, Self::Write(_) => true, _ => return None };
        Some(apply(dir,path,write,write))
    }

    /// Only a probe may dispatch through the existence adapter.
    pub(super) fn probe<D,P,R,F:FnOnce(D,P)->R>(
        &self, dir:D, path:P, apply:F,
    ) -> (out:Option<R>)
        requires self is Probe ==> apply.requires((dir,path)),
        ensures out.is_some() == (self is Probe),
            out matches Some(result) ==> apply.ensures((dir,path), result),
    {
        match self {
            Self::Probe => Some(apply(dir, path)),
            _ => None,
        }
    }


    /// Dispatch the admitted path to the only mutation permitted by this access.
    pub(super) fn mutate<D,P,R,F:FnOnce(D,P,PathMutation)->R>(
        &self, dir:D, path:P, apply:F,
    ) -> (out:Option<R>)
        requires self is Write ==> apply.requires((dir,path,PathMutation::Mkdir)),
            self is Delete ==> apply.requires((dir,path,PathMutation::Unlink)),
        ensures out.is_some() == (self is Write || self is Delete),
            out matches Some(result) ==> apply.ensures((dir,path,
                if self is Write { PathMutation::Mkdir } else { PathMutation::Unlink }), result),
    {
        let mutation = match self {
            Self::Write(_) => PathMutation::Mkdir,
            Self::Delete => PathMutation::Unlink,
            _ => return None,
        };
        Some(apply(dir, path, mutation))
    }

}

/// Error kinds observed at the VFS boundary before WIT conversion.
pub(super) enum BackendFailure<M> {
    NotFound,
    PermissionDenied,
    SandboxViolation,
    InvalidHandle,
    Other(M),
}

pub(super) enum GuestFailure<M> {
    NotFound,
    Access,
    BoundaryEscape,
    InvalidPath,
    Unknown(M),
}

impl<M> BackendFailure<M> {
    pub(super) open spec fn guest_error(self) -> GuestFailure<M> {
        match self {
            Self::NotFound => GuestFailure::NotFound,
            Self::PermissionDenied => GuestFailure::Access,
            Self::SandboxViolation => GuestFailure::BoundaryEscape,
            Self::InvalidHandle => GuestFailure::InvalidPath,
            Self::Other(message) => GuestFailure::Unknown(message),
        }
    }

    pub(super) fn classify(self) -> (guest: GuestFailure<M>)
        ensures guest == self.guest_error(),
    {
        match self {
            Self::NotFound => GuestFailure::NotFound,
            Self::PermissionDenied => GuestFailure::Access,
            Self::SandboxViolation => GuestFailure::BoundaryEscape,
            Self::InvalidHandle => GuestFailure::InvalidPath,
            Self::Other(message) => GuestFailure::Unknown(message),
        }
    }
}

/// Release the selected effect target only after write-ahead audit admission.
pub(super) fn admit_audited_target<T, E>(admission: Result<(), E>, target: T)
    -> (result: Result<T, E>)
    ensures result == match admission { Ok(()) => Ok(target), Err(error) => Err(error) },
{
    admission?;
    Ok(target)
}

/// Produce a backend future only while carrying the admitted device guard.
pub(super) fn admit_device_operation<G, S, R, E, Start: FnOnce(S) -> R>(
    admission: Result<G, E>, subject: S, start: Start,
) -> (operation: Result<(G, R), E>)
    requires admission.is_ok() ==> start.requires((subject,)),
    ensures match admission {
        Err(error) => operation == Err(error),
        Ok(guard) => operation matches Ok((held, future))
            && held == guard && start.ensures((subject,), future),
    },
{
    let guard = admission?;
    Ok((guard, start(subject)))
}

/// Return the original target only when a required parent was observed.
pub(super) fn admit_mkdir_parent<T, E>(target: T, parent_exists: Option<bool>, missing: E)
    -> (admitted: Result<T, E>)
    ensures admitted == if parent_exists == Some(false) { Err(missing) } else { Ok(target) },
{
    if parent_exists == Some(false) { Err(missing) } else { Ok(target) }
}

/// Apply the same guest read ceiling to metadata and returned bytes.
pub(super) fn fits_guest_read(size: u64, maximum: u64) -> (fits: bool)
    ensures fits == (size <= maximum),
{
    size <= maximum
}

/// Disclose the original bytes only if the returned buffer fits the guest limit.
pub(super) fn disclose_guest_read<E, TooLarge: FnOnce() -> E>(
    observed: Result<Option<Vec<u8>>, E>, maximum: u64, too_large: TooLarge,
) -> (result: Result<Vec<u8>, E>)
    requires match observed {
        Ok(Some(bytes)) => bytes@.len() > maximum ==> too_large.requires(()),
        Ok(None) => too_large.requires(()),
        Err(_) => true,
    },
    ensures match observed {
        Err(error) => result == Err(error),
        Ok(Some(bytes)) if bytes@.len() <= maximum => result == Ok(bytes),
        _ => result matches Err(error) && too_large.ensures((), error),
    },
{
    match observed? {
        Some(bytes) if fits_guest_read(bytes.len() as u64, maximum) => Ok(bytes),
        _ => Err(too_large()),
    }
}

/// Carry the immutable bytes and their audit digest as one value.
pub(super) struct WritePayload<'a, H> {
    pub(super) bytes: &'a [u8],
    pub(super) digest: H,
}

pub(super) fn bind_write_payload<'a, H, Digest: FnOnce(&'a [u8]) -> H>(
    bytes: &'a [u8], digest: Digest,
) -> (payload: WritePayload<'a, H>)
    requires digest.requires((bytes,)),
    ensures payload.bytes == bytes, digest.ensures((bytes,), payload.digest),
{
    WritePayload { bytes, digest: digest(bytes) }
}

/// Let the write adapter use only the bytes whose digest was admitted.
pub(super) fn dispatch_write_payload<'a, H, T, R, Write: FnOnce(T, &'a [u8]) -> R>(
    target: T, payload: WritePayload<'a, H>, write: Write,
) -> (result: R)
    requires write.requires((target, payload.bytes)),
    ensures write.ensures((target, payload.bytes), result),
{
    write(target, payload.bytes)
}

/// Close is attempted after every completed write. If both fail, keep the write error.
pub(super) fn write_completion<E>(written: Result<(), E>, closed: Result<(), E>)
    -> (result: Result<(), E>)
    ensures result == match written { Err(error) => Err(error), Ok(()) => closed },
{
    written?;
    closed
}

/// A native failure returns false. Keep the actual successful observation.
pub(super) fn disclose_existence<E>(observed: Result<bool, E>) -> (exists: bool)
    ensures exists == (observed == Ok(true)),
{
    matches!(observed, Ok(true))
}

/// Transform only the successful backend observation and preserve its error.
pub(super) fn project_probe<T, R, E, Project: FnOnce(T) -> R>(
    observed: Result<T,E>, project: Project,
) -> (result: Result<R,E>)
    requires observed matches Ok(value) ==> project.requires((value,)),
    ensures match observed {
        Err(error) => result == Err(error),
        Ok(value) => result matches Ok(mapped) && project.ensures((value,), mapped),
    },
{
    match observed {
        Ok(value) => Ok(project(value)),
        Err(error) => Err(error),
    }
}

pub(super) enum MetadataKind { Directory, Regular, Unknown }

pub(super) fn metadata_fields(is_dir: bool, is_file: bool, size: u64, mtime: u64)
    -> (fields: (MetadataKind, u64, u64))
    ensures fields == (
        if is_dir { MetadataKind::Directory } else if is_file { MetadataKind::Regular }
        else { MetadataKind::Unknown },
        size, mtime,
    ),
{
    let kind = if is_dir { MetadataKind::Directory }
        else if is_file { MetadataKind::Regular } else { MetadataKind::Unknown };
    (kind, size, mtime)
}


/// Preserve the existing conversion of whole VFS seconds into signed WIT time.
pub(super) fn metadata_timestamp(mtime: u64) -> (timestamp: (i64, u32))
    ensures timestamp.0 == mtime as i64, timestamp.1 == 0,
{
    (mtime as i64, 0)
}

/// All fields supplied to the generated guest metadata record.
pub(super) struct GuestFileStat {
    pub kind: MetadataKind,
    pub size: u64,
    pub mode: u32,
    pub modified: Option<(i64, u32)>,
    pub created: Option<(i64, u32)>,
    pub accessed: Option<(i64, u32)>,
}

pub(super) fn guest_file_stat(is_dir: bool, is_file: bool, size: u64, mtime: u64)
    -> (stat: GuestFileStat)
    ensures
        (stat.kind is Directory) == is_dir,
        (stat.kind is Regular) == (!is_dir && is_file),
        stat.size == size,
        stat.mode == 0,
        stat.modified == Some((mtime as i64, 0u32)),
        stat.created.is_none(),
        stat.accessed.is_none(),
{
    let (kind, size, mtime) = metadata_fields(is_dir, is_file, size, mtime);
    GuestFileStat {
        kind, size, mode: 0,
        modified: Some(metadata_timestamp(mtime)),
        created: None,
        accessed: None,
    }
}

/// Project one name per backend entry in its original order.
pub(super) fn directory_names<T, Name: Fn(T) -> String>(entries: Vec<T>, name: Name)
    -> (names: Vec<String>)
    requires forall|i: int| 0 <= i < entries@.len() ==> name.requires((entries@[i],)),
    ensures names@.len() == entries@.len(),
        forall|i: int| 0 <= i < names@.len() ==> name.ensures((entries@[i],), names[i]),
{
    let ghost original = entries@;
    let mut names = Vec::with_capacity(entries.len());
    for entry in iter: entries.into_iter()
        invariant
            iter.seq() == original,
            names@.len() == iter.index(),
            forall|i: int| 0 <= i < original.len() ==> name.requires((original[i],)),
            forall|i: int| 0 <= i < names@.len() ==> name.ensures((original[i],), names[i]),
    {
        names.push(name(entry));
    }
    names
}


}
