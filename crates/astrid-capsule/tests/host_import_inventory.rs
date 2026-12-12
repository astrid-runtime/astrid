//! Detect changes to the import surface used by the production linker.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

use astrid_capsule::engine::wasm::configure_kernel_linker;
use wasmtime::component::{Component, Linker, types::ComponentItem};
use wit_component::{
    ComponentEncoder, StringEncoding, WitPrinter, dummy_module, embed_component_metadata,
};
use wit_parser::{LiftLowerAbi, ManglingAndAbi, Resolve, TypeDefKind, WorldId, WorldItem};

#[test]
fn kernel_world_matches_the_host_import_inventory() {
    let mut resolve = Resolve::default();
    let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("wit-staging");
    let (package, _) = resolve.push_dir(wit).unwrap();
    let world = resolve.packages[package].worlds["kernel"];
    assert_eq!(
        inventory(&resolve, world),
        include_str!("fixtures/host-imports.txt")
    );
}

#[test]
fn resolved_kernel_world_links_through_production_registration() {
    let mut resolve = Resolve::default();
    let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("wit-staging");
    let (package, _) = resolve.push_dir(wit).unwrap();
    let world = resolve.packages[package].worlds["kernel"];
    // Use the full version in core import names so both ABI revisions link.
    let mut module = dummy_module(&resolve, world, ManglingAndAbi::Legacy(LiftLowerAbi::Sync));
    embed_component_metadata(&mut module, &resolve, world, StringEncoding::UTF8).unwrap();
    let bytes = ComponentEncoder::default()
        .validate(true)
        .merge_imports_based_on_semver(false)
        .module(&module)
        .unwrap()
        .encode()
        .unwrap();
    let engine = wasmtime::Engine::default();
    let component = Component::from_binary(&engine, &bytes).unwrap();

    // Confirm the generated fixture actually requests every function and
    // resource. Link success alone cannot detect an omission in the fixture.
    let ty = component.component_type();
    for item in resolve.worlds[world].imports.values() {
        let WorldItem::Interface { id, .. } = item else {
            panic!("classify the new world-level import in the hosted security contract");
        };
        let interface = &resolve.interfaces[*id];
        let name = resolve.id_of(*id).unwrap();
        let resources = interface
            .types
            .values()
            .filter(|ty| matches!(resolve.types[**ty].kind, TypeDefKind::Resource))
            .count();
        if interface.functions.is_empty() && resources == 0 {
            continue;
        }
        let Some(ComponentItem::ComponentInstance(instance)) =
            ty.get_import(&engine, &name).map(|item| item.ty)
        else {
            panic!("missing component import {name}");
        };
        let functions: BTreeSet<_> = instance
            .exports(&engine)
            .filter_map(|(name, item)| {
                matches!(item.ty, ComponentItem::ComponentFunc(_)).then_some(name)
            })
            .collect();
        assert_eq!(
            functions,
            interface.functions.keys().map(String::as_str).collect(),
            "{name} functions"
        );
        let imported_resources: BTreeSet<_> = instance
            .exports(&engine)
            .filter_map(|(name, item)| {
                matches!(item.ty, ComponentItem::Resource(_)).then_some(name)
            })
            .collect();
        for (resource, id) in &interface.types {
            if matches!(resolve.types[*id].kind, TypeDefKind::Resource) {
                assert!(
                    imported_resources.contains(resource.as_str()),
                    "{name} resource {resource}"
                );
            }
        }
    }

    let mut linker = Linker::new(&engine);
    assert!(linker.instantiate_pre(&component).is_err());
    configure_kernel_linker(&mut linker).unwrap();
    linker.instantiate_pre(&component).unwrap();
}

fn inventory(resolve: &Resolve, world: WorldId) -> String {
    let mut rows = BTreeMap::new();
    for item in resolve.worlds[world].imports.values() {
        let WorldItem::Interface { id, .. } = item else {
            panic!("classify the new world-level import in the hosted security contract");
        };
        let name = resolve.id_of(*id).unwrap();
        let interface = &resolve.interfaces[*id];
        let mut printer = WitPrinter::default();
        printer
            .emit_docs(false)
            .print_interface(resolve, *id)
            .unwrap();
        let mut surface = String::from(printer.output);
        // A resource has an implicit host destructor even if it has no methods.
        for (resource, ty) in &interface.types {
            if matches!(resolve.types[*ty].kind, TypeDefKind::Resource) {
                writeln!(surface, "[drop]{resource}").unwrap();
            }
        }
        assert!(rows.insert(name, surface).is_none());
    }
    let mut inventory = String::new();
    for (name, surface) in rows {
        if !inventory.is_empty() {
            inventory.push('\n');
        }
        writeln!(inventory, "## {name}\n\n{}", surface.trim_end()).unwrap();
    }
    inventory
}

#[test]
fn changing_resource_ownership_changes_the_inventory() {
    fn inventory_for(parameter: &str, docs: &str) -> String {
        let source = format!(
            "package test:inventory;
            interface storage {{
                resource file;
                /// {docs}
                read: func(target: {parameter});
            }}
            world kernel {{ import storage; }}"
        );
        let mut resolve = Resolve::default();
        let package = resolve.push_str("storage.wit", &source).unwrap();
        inventory(&resolve, resolve.packages[package].worlds["kernel"])
    }
    let borrowed = inventory_for("borrow<file>", "Read a file.");
    assert_ne!(borrowed, inventory_for("own<file>", "Read a file."));
    assert_eq!(
        borrowed,
        inventory_for("borrow<file>", "Read its contents.")
    );
}

#[test]
fn guest_effect_contract_covers_the_resolved_interfaces_and_resource_drops() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let register = include_str!("../../../verification/hosted-guest-effect-register.md");
    let section = register
        .split_once("## Guest host implementation inventory")
        .unwrap()
        .1
        .split_once("\n### ")
        .unwrap()
        .0;
    let mut documented = BTreeMap::new();
    for row in section
        .lines()
        .filter(|line| line.starts_with("| `astrid:"))
    {
        let mut cells = row.trim_matches('|').split('|').map(str::trim);
        let name = cells.next().unwrap().trim_matches('`');
        let functions: usize = cells.next().unwrap().parse().unwrap();
        let drops: usize = cells.next().unwrap().parse().unwrap();
        let adapter = cells.next().unwrap().trim_matches('`');
        assert!(
            crate_dir
                .join("src/engine/wasm/host")
                .join(adapter)
                .is_file(),
            "{name} adapter"
        );
        assert!(
            !cells.next().unwrap().is_empty(),
            "{name} effect obligation"
        );
        assert!(
            documented
                .insert(name.to_owned(), (functions, drops))
                .is_none()
        );
    }

    let mut resolve = Resolve::default();
    let (package, _) = resolve.push_dir(crate_dir.join("wit-staging")).unwrap();
    let world = resolve.packages[package].worlds["kernel"];
    let mut actual = BTreeMap::new();
    for item in resolve.worlds[world].imports.values() {
        let WorldItem::Interface { id, .. } = item else {
            panic!("classify the new world-level import in the hosted security contract");
        };
        let interface = &resolve.interfaces[*id];
        let drops = interface
            .types
            .values()
            .filter(|ty| matches!(resolve.types[**ty].kind, TypeDefKind::Resource))
            .count();
        actual.insert(
            resolve.id_of(*id).unwrap(),
            (interface.functions.len(), drops),
        );
    }
    assert_eq!(documented, actual);
}

const EFFECT_REGISTERS: &[(&str, &str)] = &[
    (
        "astrid:approval/host@1.0.0",
        "### Guest approval effect register",
    ),
    (
        "astrid:elicit/host@1.0.0",
        "### Guest elicitation effect register",
    ),
    ("astrid:fs/host@1.0.0", "### Filesystem effect register"),
    ("astrid:http/host@1.0.0", "### HTTP 1.0 effect register"),
    ("astrid:http/host@1.1.0", "### HTTP 1.1 effect register"),
    (
        "astrid:identity/host@1.0.0",
        "### Guest identity effect register",
    ),
    ("astrid:io/error@1.0.0", "### IO error effect register"),
    ("astrid:io/poll@1.0.0", "### IO poll effect register"),
    ("astrid:io/streams@1.0.0", "### IO stream effect register"),
    ("astrid:ipc/host@1.0.0", "### Guest IPC effect register"),
    ("astrid:kv/host@1.0.0", "### Guest KV effect register"),
    ("astrid:net/host@1.0.0", "### Network effect register"),
    ("astrid:process/host@1.0.0", "### Process effect register"),
    ("astrid:process/host@1.1.0", "### Process effect register"),
    (
        "astrid:request-context/host@1.0.0",
        "### Request-context effect register",
    ),
    ("astrid:sys/host@1.0.0", "### System effect register"),
    (
        "astrid:uplink/host@1.0.0",
        "### Guest uplink effect register",
    ),
];

#[test]
fn every_effectful_resolved_import_has_a_complete_named_register() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut resolve = Resolve::default();
    let (package, _) = resolve.push_dir(crate_dir.join("wit-staging")).unwrap();
    let world = resolve.packages[package].worlds["kernel"];
    let actual: BTreeSet<_> = resolve.worlds[world]
        .imports
        .values()
        .filter_map(|item| {
            let WorldItem::Interface { id, .. } = item else {
                panic!("classify the new world-level import in the hosted security contract");
            };
            let interface = &resolve.interfaces[*id];
            let has_drop = interface
                .types
                .values()
                .any(|ty| matches!(resolve.types[*ty].kind, TypeDefKind::Resource));
            (!interface.functions.is_empty() || has_drop).then(|| resolve.id_of(*id).unwrap())
        })
        .collect();
    let mapped: BTreeSet<_> = EFFECT_REGISTERS
        .iter()
        .map(|(interface, _)| (*interface).to_owned())
        .collect();
    assert_eq!(
        mapped.len(),
        EFFECT_REGISTERS.len(),
        "duplicate register mapping"
    );
    assert_eq!(
        mapped, actual,
        "every effectful import needs a named register"
    );
    for (interface, section) in EFFECT_REGISTERS {
        effect_register_names_every_resolved_import_and_drop(section, interface);
    }
}

fn effect_register_names_every_resolved_import_and_drop(section_name: &str, interface_name: &str) {
    let register = include_str!("../../../verification/hosted-guest-effect-register.md");
    let table = register
        .split_once(section_name)
        .unwrap_or_else(|| panic!("missing {section_name}"))
        .1;
    let mut documented = BTreeSet::new();
    for row in table
        .lines()
        .skip_while(|line| !line.starts_with("| WIT function or destructor |"))
        .skip(2)
        .take_while(|line| line.starts_with("| `"))
    {
        let mut cells = row.trim_matches('|').split('|').map(str::trim);
        let name = cells.next().unwrap().trim_matches('`');
        assert!(!cells.next().unwrap().is_empty(), "{name} effect");
        for adapter in cells.next().unwrap().split(',') {
            let adapter = adapter.trim().trim_matches('`');
            assert!(
                !adapter.is_empty()
                    && Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("src/engine/wasm/host")
                        .join(adapter)
                        .is_file(),
                "{name} adapter {adapter}"
            );
        }
        assert!(!cells.next().unwrap().is_empty(), "{name} proof obligation");
        assert!(documented.insert(name.to_owned()), "duplicate {name}");
    }

    let mut resolve = Resolve::default();
    let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("wit-staging");
    let (package, _) = resolve.push_dir(wit).unwrap();
    let world = resolve.packages[package].worlds["kernel"];
    let interface = resolve.worlds[world]
        .imports
        .values()
        .find_map(|item| match item {
            WorldItem::Interface { id, .. }
                if resolve.id_of(*id).as_deref() == Some(interface_name) =>
            {
                Some(&resolve.interfaces[*id])
            },
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {interface_name}"));
    let mut actual = BTreeSet::new();
    for function in interface.functions.values() {
        let name = match function.kind.resource() {
            Some(ty) => format!(
                "{}.{}",
                resolve.types[ty].name.as_deref().expect("named resource"),
                function.item_name()
            ),
            None => function.item_name().to_owned(),
        };
        assert!(actual.insert(name));
    }
    for (resource, ty) in &interface.types {
        if matches!(resolve.types[*ty].kind, TypeDefKind::Resource) {
            assert!(actual.insert(format!("[drop]{resource}")));
        }
    }
    assert_eq!(documented, actual);
}
