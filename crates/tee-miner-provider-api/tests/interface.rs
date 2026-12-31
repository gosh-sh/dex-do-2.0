//! Technical specification section 11.2: the types between the core and a plugin are the ones that the
//! specification shows, with the same fields, variants and methods.
use quote::{format_ident, ToTokens};
use std::collections::BTreeMap;
use syn::{visit_mut::VisitMut, ImplItem, Item, TraitItem, Visibility};

const SPECIFICATION: &str = include_str!("../../../specs/TEE_Miner_Technical_Specification.md");
const SOURCE: &str = include_str!("../src/lib.rs");

/// Removes what the two texts may write differently: comments and derives, the path before a name,
/// the mark of an unused parameter, the comma after the last parameter and a method's body.
struct Plain;

impl VisitMut for Plain {
    fn visit_attributes_mut(&mut self, attributes: &mut Vec<syn::Attribute>) {
        attributes.clear();
    }

    fn visit_path_mut(&mut self, path: &mut syn::Path) {
        syn::visit_mut::visit_path_mut(self, path);
        let name = path.segments.pop().expect("a name").into_value();
        *path = name.into();
    }

    fn visit_pat_ident_mut(&mut self, parameter: &mut syn::PatIdent) {
        let name = parameter.ident.to_string();
        parameter.ident = format_ident!("{}", name.trim_start_matches('_'));
    }

    fn visit_signature_mut(&mut self, signature: &mut syn::Signature) {
        syn::visit_mut::visit_signature_mut(self, signature);
        signature.inputs.pop_punct();
    }

    fn visit_block_mut(&mut self, body: &mut syn::Block) {
        body.stmts.clear();
    }
}

/// Every public type with its public fields, its variants or its trait methods, and with the public
/// methods of its own.
fn interface(source: &str) -> BTreeMap<String, Vec<String>> {
    let mut file = syn::parse_file(source).expect("Rust source");
    Plain.visit_file_mut(&mut file);
    let mut found = BTreeMap::<_, Vec<String>>::new();
    let public = |visibility: &Visibility| matches!(visibility, Visibility::Public(_));
    let text = |part: &dyn ToTokens| part.to_token_stream().to_string();
    for item in &file.items {
        let (name, parts): (_, Vec<_>) = match item {
            Item::Struct(item) if public(&item.vis) => {
                let fields = item.fields.iter().filter(|field| public(&field.vis));
                (&item.ident, fields.map(|field| text(field)).collect())
            }
            Item::Enum(item) if public(&item.vis) => (
                &item.ident,
                item.variants.iter().map(|part| text(part)).collect(),
            ),
            Item::Type(item) if public(&item.vis) => (&item.ident, vec![text(&item.ty)]),
            Item::Trait(item) if public(&item.vis) => {
                let methods = item.items.iter().map(|part| match part {
                    TraitItem::Fn(method) => text(method),
                    other => text(other),
                });
                (
                    &item.ident,
                    methods.chain([text(&item.supertraits)]).collect(),
                )
            }
            Item::Impl(item) if item.trait_.is_none() => {
                let syn::Type::Path(own) = &*item.self_ty else {
                    continue;
                };
                let name = &own.path.segments[0].ident;
                let methods = item.items.iter().filter_map(|part| match part {
                    ImplItem::Fn(method) if public(&method.vis) => {
                        Some(text(&method.sig).replace("Self", &name.to_string()))
                    }
                    _ => None,
                });
                (name, methods.collect())
            }
            _ => continue,
        };
        found.entry(name.to_string()).or_default().extend(parts);
    }
    found.values_mut().for_each(|parts| parts.sort());
    found
}

#[test]
fn the_plugin_interface_is_the_one_of_the_specification() {
    let shown = SPECIFICATION
        .split("```rust\n")
        .find(|block| block.contains("pub trait ProviderPlugin"))
        .and_then(|block| block.split("\n```").next())
        .expect("the interface of section 11.2");
    let mut built = interface(SOURCE);
    // §11.2 shows the error variants. Also pin the core's classifiers
    // (§11.4 and §22) and the response data required outside the example.
    let additions = interface(
        r#"
        impl PluginError {
            pub fn is_internal(&self) -> bool {}
            pub fn is_unanswered(&self) -> bool {}
            pub fn invalid() -> Self {}
            pub fn is_invalid(&self) -> bool {}
            pub fn unreadable() -> Self {}
            pub fn is_local(&self) -> bool {}
            pub fn locked() -> Self {}
            pub fn is_locked(&self) -> bool {}
            pub fn switched_off() -> Self {}
            pub fn is_switched_off(&self) -> bool {}
        }
        pub struct Outcome {
            // §10.9 probe answer and §11.2 response progress.
            pub unanswered: bool,
            // §11.2 rule 7 and §12.1 receipt fields.
            pub write_short_tokens: Option<u64>,
            pub write_long_tokens: Option<u64>,
            // X6 original provider receipt and §12.2 metadata overflow.
            pub provider_receipt: Option<Vec<u8>>,
            pub oversized: bool,
        }
        // §10.6 step 8 distinguishes visible content from reasoning alone.
        pub trait Progress: Send {
            fn visible(&mut self) {}
        }
        pub trait ProviderPlugin: Send + Sync {
            // §11.2 method table following the example.
            async fn context_lengths(&self, net: &Origins, profile: &Profile, session: &Session)
                -> Option<BTreeMap<String, Option<u32>>> {}
            async fn account_empty(&self, net: &Origins, profile: &Profile, session: &Session)
                -> bool {}
            fn respell(&self, session: &Session, model: &ModelEntry, probe: bool)
                -> Option<Box<dyn Respell>> {}
            // X6 and rule case bfa47f91: ordinary plugins may omit these four.
            fn protected_release_id(&self) -> Option<[u8; 32]> {}
            async fn qualify(&self, net: &Origins, profile: &Profile, session: &Session,
                model: &ModelEntry, challenge: &[u8; 32]) -> Result<Qualified, PluginError> {}
            async fn qualify_with_state(&self, net: &Origins, profile: &Profile, session: &Session,
                model: &ModelEntry, challenge: &[u8; 32])
                -> Result<(Qualified, Option<QualifiedState>), PluginError> {}
            async fn prepare_qualified(&self, net: &Origins, profile: &Profile, session: &Session,
                model: &ModelEntry, qualification: QualifiedPreparation<'_>, body: Value,
                stream: bool, cache_long_s: u32, operation: OperationHandle)
                -> Result<Prepared, PluginError> {}
        }
        "#,
    );
    // §11.2 specifies the probe signature. The standard adapter (§11.3)
    // supplies its native format by default. Require that default as well.
    let mut expected = interface(&shown.replace(
        "limit: u32) -> serde_json::Value;",
        "limit: u32) -> serde_json::Value {}",
    ));
    for (name, extra) in additions {
        let parts = expected.get_mut(&name).expect("type in section 11.2");
        for part in extra {
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
        parts.sort();
    }
    for (name, shown) in expected {
        let mut parts = built
            .remove(&name)
            .unwrap_or_else(|| panic!("{name} is missing"));
        // The specification leaves the rest of these three types to the program.
        if ["LiveConnection", "Origins", "SecretRedactor"].contains(&name.as_str()) {
            parts.retain(|part| shown.contains(part));
        }
        assert_eq!(parts, shown, "{name}: built and shown");
    }
}
