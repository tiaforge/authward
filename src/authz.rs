//! Group-membership authorization (Phase 4).
//!
//! Group membership only — no arbitrary claim matching (the plan's
//! locked-in decision). No `required_group` configured on a host means
//! no check: any valid login passes, which is the default.

use serde_json::Value;

/// Checks whether `claims_json[claim_name]` contains `required_group`.
/// Accepts either the conventional JSON array of strings (pocket-id,
/// Keycloak, Authentik all shape it this way) or a single string. Any
/// other shape, or a missing/null claim, fails closed — an authorization
/// check that can't make sense of its input denies rather than guesses.
pub fn has_required_group(claims_json: &Value, claim_name: &str, required_group: &str) -> bool {
    match claims_json.get(claim_name) {
        Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(required_group)),
        Some(Value::String(s)) => s == required_group,
        _ => false,
    }
}

/// Outcome of looking up a request's `path_required_groups` override.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathGroupOverride<'a> {
    /// A `path_required_groups` entry matches: check ONLY this group
    /// (it replaces the host's `required_group` for this request).
    Override(&'a str),
    /// No entry applies — check the host's own `required_group`, which
    /// is itself optional (`None` = any valid login passes).
    NoOverride,
    /// The host has `path_required_groups` configured, but this request's
    /// target can't be safely matched against them — callers must deny
    /// (403), never fall back to the host's `required_group`.
    Ambiguous,
}

/// Finds the first `path_required_groups` entry (in list order) whose
/// path pattern matches `raw_target`, if any — the same path-matching
/// rules as `bypass_paths` (exact match, or a trailing-`/*` prefix
/// match), with one deliberate widening: a `/x/*` entry also matches
/// bare `/x` (see `path_group_pattern_matches`).
///
/// This must fail CLOSED, unlike a naive "no match → no override": the
/// fallback is the host's `required_group`, which is optional and often
/// unset (or a weaker group), so treating an unmatchable path as
/// `NoOverride` would let any logged-in user reach `/admin//secret`,
/// `/admin/./secret`, `/admin;x/secret` and the like, which most
/// backends normalize to `/admin/secret` before routing. So, when (and
/// only when) the host has at least one entry configured:
///
/// - an absent `raw_target`, or one that fails the same conservative
///   normalization `bypass_paths` uses (dot-segments, `//`, `;`, double-
///   encoding, a fragment), is `Ambiguous`;
/// - so is a path whose case-insensitive match would pick a different
///   entry than its exact match (including "some entry" vs "none"), e.g.
///   `/ADMIN/secret` against `/admin/*` — backends with case-insensitive
///   routing (Express's default) would serve it as `/admin/secret`.
///
/// A host with no `path_required_groups` always gets `NoOverride`,
/// whatever the request target — exactly the pre-override behavior.
pub fn matching_path_required_group<'a>(
    raw_target: Option<&str>,
    overrides: &'a [crate::config::PathRequiredGroup],
) -> PathGroupOverride<'a> {
    if overrides.is_empty() {
        return PathGroupOverride::NoOverride;
    }
    let Some(normalized) = raw_target.and_then(crate::bypass::normalize_for_bypass_match) else {
        return PathGroupOverride::Ambiguous;
    };

    let exact = overrides
        .iter()
        .position(|o| path_group_pattern_matches(&o.path, &normalized));
    let normalized_lower = normalized.to_lowercase();
    let case_insensitive = overrides
        .iter()
        .position(|o| path_group_pattern_matches(&o.path.to_lowercase(), &normalized_lower));

    if exact != case_insensitive {
        return PathGroupOverride::Ambiguous;
    }
    match exact {
        Some(i) => PathGroupOverride::Override(overrides[i].required_group.as_str()),
        None => PathGroupOverride::NoOverride,
    }
}

/// Compares one `path_required_groups` pattern against an already-
/// normalized request path: `bypass::path_matches`, plus a `/x/*` pattern
/// also matching exactly `/x`.
///
/// For `bypass_paths` the trailing `/` of `/x/*` is a hard boundary —
/// widening a bypass is never safe, and `/share` may well be a different
/// (protected) page from what lives under `/share/`. Here the direction is
/// reversed: not matching means falling back to the host's own
/// `required_group`, which is optional and often weaker, so a host with
/// `/admin/*` requiring `admins` would otherwise hand `/admin` itself —
/// typically the admin index page, which many backends serve for both
/// `/admin` and `/admin/` — to any logged-in user. The bare path is then
/// checked against the entry's group alone, exactly like `/admin/` and
/// everything under it already are. Only the exact base path is added:
/// `/administrator` still doesn't match `/admin/*`. A bare `/*` already
/// covers `/`, so it needs nothing extra.
fn path_group_pattern_matches(pattern: &str, normalized: &str) -> bool {
    crate::bypass::path_matches(pattern, normalized)
        || pattern
            .strip_suffix("/*")
            .is_some_and(|base| !base.is_empty() && base == normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn array_membership() {
        let claims = json!({"groups": ["admins", "users"]});
        assert!(has_required_group(&claims, "groups", "admins"));
        assert!(!has_required_group(&claims, "groups", "root"));
    }

    #[test]
    fn single_string_value() {
        let claims = json!({"groups": "admins"});
        assert!(has_required_group(&claims, "groups", "admins"));
        assert!(!has_required_group(&claims, "groups", "users"));
    }

    #[test]
    fn missing_or_wrong_shape_fails_closed() {
        assert!(!has_required_group(&json!({}), "groups", "admins"));
        assert!(!has_required_group(
            &json!({"groups": null}),
            "groups",
            "admins"
        ));
        assert!(!has_required_group(
            &json!({"groups": 42}),
            "groups",
            "admins"
        ));
        assert!(!has_required_group(
            &json!({"groups": [1, 2]}),
            "groups",
            "admins"
        ));
    }

    #[test]
    fn respects_configured_claim_name() {
        let claims = json!({"roles": ["admins"], "groups": []});
        assert!(has_required_group(&claims, "roles", "admins"));
        assert!(!has_required_group(&claims, "groups", "admins"));
    }

    fn overrides(entries: &[(&str, &str)]) -> Vec<crate::config::PathRequiredGroup> {
        entries
            .iter()
            .map(|(path, group)| crate::config::PathRequiredGroup {
                path: (*path).to_string(),
                required_group: (*group).to_string(),
            })
            .collect()
    }

    #[test]
    fn matching_path_required_group_finds_a_matching_entry() {
        let overrides = overrides(&[("/admin/*", "admins")]);
        assert_eq!(
            matching_path_required_group(Some("/admin/dashboard"), &overrides),
            PathGroupOverride::Override("admins")
        );
    }

    #[test]
    fn matching_path_required_group_first_match_wins() {
        let overrides = overrides(&[("/admin/*", "admins"), ("/admin/reports/*", "reporters")]);
        assert_eq!(
            matching_path_required_group(Some("/admin/reports/q1"), &overrides),
            PathGroupOverride::Override("admins"),
            "the first matching entry in list order wins, even if a later one is more specific"
        );
    }

    #[test]
    fn matching_path_required_group_no_match_returns_no_override() {
        let overrides = overrides(&[("/admin/*", "admins")]);
        assert_eq!(
            matching_path_required_group(Some("/public"), &overrides),
            PathGroupOverride::NoOverride
        );
        assert_eq!(
            matching_path_required_group(Some("/public?x=/admin/y"), &overrides),
            PathGroupOverride::NoOverride
        );
    }

    #[test]
    fn matching_path_required_group_non_canonical_input_is_ambiguous() {
        let overrides = overrides(&[("/admin/*", "admins")]);
        for target in [
            "/admin/../admin/x",
            "/admin//secret",
            "/admin/./secret",
            "//admin/secret",
            "/admin;x/secret",
            "/public/..;/admin/secret",
            "/admin/%2568",
            "/admin/x#frag",
            "/admin/%zz",
            // Non-canonical even though it targets no override at all:
            // we can't know where the backend will route it.
            "/other//x",
        ] {
            assert_eq!(
                matching_path_required_group(Some(target), &overrides),
                PathGroupOverride::Ambiguous,
                "{target}"
            );
        }
        assert_eq!(
            matching_path_required_group(None, &overrides),
            PathGroupOverride::Ambiguous
        );
    }

    #[test]
    fn matching_path_required_group_case_only_match_is_ambiguous() {
        let overrides = overrides(&[("/admin/*", "admins")]);
        assert_eq!(
            matching_path_required_group(Some("/ADMIN/secret"), &overrides),
            PathGroupOverride::Ambiguous
        );
        assert_eq!(
            matching_path_required_group(Some("/Admin/secret"), &overrides),
            PathGroupOverride::Ambiguous
        );
        // An exact match that a case-insensitive match agrees with is fine.
        assert_eq!(
            matching_path_required_group(Some("/admin/Secret"), &overrides),
            PathGroupOverride::Override("admins")
        );
    }

    #[test]
    fn matching_path_required_group_case_insensitive_picking_a_different_entry_is_ambiguous() {
        let overrides = overrides(&[("/Reports/*", "auditors"), ("/reports/*", "reporters")]);
        assert_eq!(
            matching_path_required_group(Some("/reports/q1"), &overrides),
            PathGroupOverride::Ambiguous
        );
    }

    #[test]
    fn matching_path_required_group_wildcard_also_covers_the_bare_base_path() {
        let admin = overrides(&[("/admin/*", "admins")]);
        for target in ["/admin", "/admin?x=1", "/admin/", "/admin/x"] {
            assert_eq!(
                matching_path_required_group(Some(target), &admin),
                PathGroupOverride::Override("admins"),
                "{target}"
            );
        }
        // Only the exact base path, not anything sharing its prefix.
        for target in ["/administrator", "/admin-old", "/adm"] {
            assert_eq!(
                matching_path_required_group(Some(target), &admin),
                PathGroupOverride::NoOverride,
                "{target}"
            );
        }
        // Both passes agree on the bare path, so only a case-only match
        // of it is ambiguous.
        assert_eq!(
            matching_path_required_group(Some("/ADMIN"), &admin),
            PathGroupOverride::Ambiguous
        );
        // Nested entries: the bare path of a later, more specific entry
        // still goes to the first match in list order.
        let nested = overrides(&[("/reports/*", "reporters"), ("/*", "users")]);
        assert_eq!(
            matching_path_required_group(Some("/reports"), &nested),
            PathGroupOverride::Override("reporters")
        );
        assert_eq!(
            matching_path_required_group(Some("/"), &nested),
            PathGroupOverride::Override("users")
        );
    }

    #[test]
    fn path_group_wildcard_widening_does_not_touch_bypass_matching() {
        assert!(path_group_pattern_matches("/admin/*", "/admin"));
        assert!(!crate::bypass::path_matches("/admin/*", "/admin"));
        assert!(!path_group_pattern_matches("/admin", "/admin/"));
        assert!(path_group_pattern_matches("/*", "/"));
    }

    #[test]
    fn matching_path_required_group_empty_overrides_never_ambiguous() {
        for target in [None, Some("/admin//x"), Some("/a;b"), Some("/ADMIN")] {
            assert_eq!(
                matching_path_required_group(target, &[]),
                PathGroupOverride::NoOverride
            );
        }
    }
}
