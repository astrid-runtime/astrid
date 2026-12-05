//! Connect the hosted contract and `OpenAPI` drift checks to Axum registrations.
use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, Item, Lit};

#[derive(Default)]
struct Registrations(BTreeSet<String>);

impl Registrations {
    fn add(&mut self, verb: &syn::Ident, path: &str) {
        let key = format!("{} {path}", verb.to_string().to_ascii_uppercase());
        assert!(self.0.insert(key.clone()), "duplicate gateway route {key}");
    }

    fn handlers(&mut self, path: &str, expression: &Expr) {
        match expression {
            Expr::Call(call) => {
                let Expr::Path(function) = call.func.as_ref() else {
                    panic!("unrecognized method router at {path}");
                };
                self.add(function.path.get_ident().expect("HTTP method"), path);
            },
            Expr::MethodCall(call) => {
                self.handlers(path, &call.receiver);
                self.add(&call.method, path);
            },
            _ => panic!("unrecognized handler registration at {path}"),
        }
    }
}

impl<'ast> Visit<'ast> for Registrations {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if node.attrs.iter().any(|attribute| {
            attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|id| id == "test")
        }) {
            return;
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        match node.method.to_string().as_str() {
            "route" => {
                let Expr::Lit(literal) = &node.args[0] else {
                    panic!("gateway path must be accounted for");
                };
                let Lit::Str(path) = &literal.lit else {
                    panic!("expected a gateway path string");
                };
                self.handlers(&path.value(), &node.args[1]);
            },
            "merge" => {
                // Both expressions refer to builders in this source file. A new
                // mounted service needs its own method and target inventory.
                let known = match &node.args[0] {
                    Expr::Path(path) => path.path.is_ident("authed"),
                    Expr::Call(call) => {
                        matches!(&*call.func, Expr::Path(path) if path.path.is_ident("build_session_router"))
                    },
                    _ => false,
                };
                assert!(known, "account for the merged gateway router");
            },
            "nest" | "nest_service" | "route_service" | "fallback" | "fallback_service" => {
                panic!(
                    "account for {} in the hosted gateway inventory",
                    node.method
                );
            },
            _ => {},
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// The two authenticated builders compose before `require_session` is applied.
/// Account for new routing builders explicitly when the composition changes.
pub(super) fn registered_methods() -> BTreeMap<String, bool> {
    let source = syn::parse_file(include_str!("../../src/routes/mod.rs")).unwrap();
    let mut methods = BTreeMap::new();
    for item in &source.items {
        let Item::Fn(function) = item else {
            continue;
        };
        let mut inventory = Registrations::default();
        inventory.visit_block(&function.block);
        if inventory.0.is_empty() {
            continue;
        }
        let bearer = match function.sig.ident.to_string().as_str() {
            "build_with_workspace_and_probe" => false,
            "build_authed_router" | "build_session_router" => true,
            other => panic!("classify HTTP registrations in {other}"),
        };
        for operation in inventory.0 {
            assert!(
                methods.insert(operation.clone(), bearer).is_none(),
                "duplicate gateway route {operation}"
            );
        }
    }
    methods
}

#[tokio::test]
async fn composed_router_enforces_the_declared_admission_class() {
    use super::{Body, Request, ServiceExt, StatusCode, fresh_state_with_distro, routes};
    let router = routes::build(fresh_state_with_distro(None));
    let manifest: toml::Value =
        toml::from_str(include_str!("../../../../e2e/http-scenarios.toml")).unwrap();
    let registered = registered_methods();
    for (operation, entry) in manifest["routes"].as_table().unwrap() {
        assert!(
            entry["effect"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "missing effect obligation: {operation}"
        );
        let access = entry["auth"].as_str().unwrap();
        let bearer = match access {
            "public" | "public_token" => false,
            "bearer" => true,
            other => panic!("unclassified admission {other} for {operation}"),
        };
        assert_eq!(
            registered.get(operation),
            Some(&bearer),
            "gateway access class for {operation}"
        );
        let (verb, path) = operation.split_once(' ').unwrap();
        let uri = sample_path(path);
        // Axum dispatches HEAD through GET when no explicit HEAD handler exists.
        for method in std::iter::once(verb).chain((verb == "GET").then_some("HEAD")) {
            let request = Request::builder()
                .method(method)
                .uri(&uri)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            let status = response.status();
            match access {
                "bearer" => assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}"),
                // No content type or body: the request must reach the JSON extractor.
                "public_token" => assert_eq!(
                    status,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "{method} {path}"
                ),
                "public" if path == "/healthz" => assert!(matches!(
                    status,
                    StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
                )),
                _ => assert_eq!(status, StatusCode::OK, "{method} {path}"),
            }
        }
    }
}

fn sample_path(path: &str) -> String {
    path.split('/')
        .map(|s| if s.starts_with('{') { "sample" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
async fn registered_methods_match_dispatch_on_the_composed_router() {
    use super::{
        Body, PrincipalId, Request, ServiceExt, StatusCode, fresh_state_with_distro, header,
        mint_bearer, routes,
    };
    let state = fresh_state_with_distro(None);
    let bearer = mint_bearer(&state.signing.signer, &PrincipalId::default(), 3600);
    let router = routes::build(state);
    let mut paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for operation in registered_methods().into_keys() {
        let (verb, path) = operation.split_once(' ').unwrap();
        let allowed = paths.entry(path.to_owned()).or_default();
        allowed.insert(verb.to_owned());
        if verb == "GET" {
            allowed.insert("HEAD".into());
        }
    }
    for (path, expected) in paths {
        let request = Request::builder()
            .method("TRACE")
            .uri(sample_path(&path))
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        let actual: BTreeSet<_> = response.headers()[header::ALLOW]
            .to_str()
            .unwrap()
            .split(',')
            .map(|method| method.trim().to_owned())
            .collect();
        assert_eq!(actual, expected, "{path}");
    }
}
