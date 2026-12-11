//! Configuration disclosure follows declared key source and invocation precedence.
use vstd::prelude::*;

verus! {

fn configuration_source_and_key(
    key: u64, stored_key: u64, secret: bool,
    secret_value: Option<u64>, overlay: Option<u64>, default: Option<u64>,
) -> (out: Option<u64>)
    ensures out == if key != stored_key { None } else if secret {
        secret_value
    } else {
        match overlay { Some(value) => Some(value), None => default }
    },
{
    crate::guest_config::config_value(key, secret,
        |selected: u64| -> (out: Option<u64>)
            ensures out == if selected == stored_key { secret_value } else { None },
        { if selected == stored_key { secret_value } else { None } },
        |selected: u64| -> (out: Option<u64>)
            ensures out == if selected == stored_key { overlay } else { None },
        { if selected == stored_key { overlay } else { None } },
        |selected: u64| -> (out: Option<u64>)
            ensures out == if selected == stored_key { default } else { None },
        { if selected == stored_key { default } else { None } },
    )
}

}
