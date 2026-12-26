//! GitHub release endpoints and the explicit redirect budget.

use reqwest::Url;

use crate::error::{GatewayError, GatewayResult};

use super::decision::{self, Endpoint, Host};
use super::internal;

pub(super) struct Target {
    endpoint: Endpoint,
    url: Url,
    redirects: u8,
}

impl Target {
    pub(super) fn latest(org: &str, repo: &str) -> GatewayResult<Self> {
        let valid = |name: &str| {
            !name.is_empty()
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !valid(org) || !valid(repo) {
            return Err(GatewayError::BadRequest(
                "invalid GitHub repository name".into(),
            ));
        }
        Self::parse(
            Endpoint::Metadata,
            &format!("https://api.github.com/repos/{org}/{repo}/releases/latest"),
        )
    }

    pub(super) fn asset(url: &str) -> GatewayResult<Self> {
        Self::parse(Endpoint::Asset, url)
    }

    fn parse(endpoint: Endpoint, url: &str) -> GatewayResult<Self> {
        let url = Url::parse(url).map_err(|_| internal("invalid GitHub release URL"))?;
        Self::checked(endpoint, url, 0)
    }

    fn checked(endpoint: Endpoint, url: Url, redirects: u8) -> GatewayResult<Self> {
        let valid_origin = url.scheme() == "https"
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none();
        let parts: Vec<_> = url.path_segments().into_iter().flatten().collect();
        let (host, release_path) = match url.host_str() {
            Some("api.github.com") => (
                Host::Api,
                url.query().is_none()
                    && matches!(
                        parts.as_slice(),
                        ["repos", _, _, "releases", "latest"]
                            | ["repositories", _, "releases", "latest"]
                    ),
            ),
            Some("github.com") => (
                Host::Web,
                matches!(parts.as_slice(), [_, _, "releases", "download", _, _, ..]),
            ),
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com") => {
                (Host::ReleaseCdn, false)
            },
            _ => (Host::Other, false),
        };
        if !decision::allows_target(endpoint, host, valid_origin, release_path, redirects) {
            return Err(internal("refusing GitHub release destination"));
        }
        Ok(Self {
            endpoint,
            url,
            redirects,
        })
    }

    pub(super) const fn url(&self) -> &Url {
        &self.url
    }

    pub(super) fn redirect(self, location: &str) -> GatewayResult<Self> {
        let url = self
            .url
            .join(location)
            .map_err(|_| internal("invalid GitHub release redirect URL"))?;
        Self::checked(self.endpoint, url, self.redirects.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str = "https://github.com/astrid-runtime/astrid/releases/download/v1/a.capsule";
    const CDN: &str = "https://release-assets.githubusercontent.com/github-production-release-asset/asset?signature=fixture";

    #[test]
    fn scoped_redirects_keep_metadata_and_release_assets_separate() {
        let latest = Target::latest("astrid-runtime", "astrid").unwrap();
        assert_eq!(
            latest
                .redirect("/repositories/1/releases/latest")
                .unwrap()
                .url()
                .as_str(),
            "https://api.github.com/repositories/1/releases/latest"
        );
        assert!(Target::latest("astrid-runtime", "..").is_err());
        assert!(
            Target::latest("astrid-runtime", "astrid")
                .unwrap()
                .redirect(ASSET)
                .is_err()
        );
        assert!(Target::asset(CDN).is_err());
        assert_eq!(
            Target::asset(ASSET)
                .unwrap()
                .redirect(CDN)
                .unwrap()
                .url()
                .as_str(),
            CDN
        );
        assert!(
            Target::asset(ASSET)
                .unwrap()
                .redirect("https://example.com/archive")
                .is_err()
        );
        assert!(
            Target::asset(ASSET)
                .unwrap()
                .redirect("https://github.com:444/repo/asset")
                .is_err()
        );
    }

    #[test]
    fn redirect_budget_bounds_the_number_of_admitted_requests() {
        let mut target = Target::asset(ASSET).unwrap();
        for _ in 0..10 {
            target = target.redirect(ASSET).unwrap();
        }
        assert!(target.redirect(ASSET).is_err());
    }
}
