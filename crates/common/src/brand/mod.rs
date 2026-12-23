/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

pub mod color;
pub mod email;
pub mod image;
pub mod logo;
pub mod public;
pub mod raster;
pub mod style;
pub mod text;

use crate::Server;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only
use crate::brand::style::{BrandFields, BrandStyle};
use registry::schema::{
    enums::{BrandField, BrandFieldAccess},
    structs::{ManagedBrand, Tenant},
};
// SPDX-SnippetEnd
use ahash::AHashMap;
use registry::schema::{
    enums::Locale,
    structs::{Brand, BrandText, Branding, Domain, PublicLink},
};
use std::sync::Arc;
use trc::AddContext;
use types::id::Id;
use utils::{
    map::vec_map::VecMap,
    outbound::{OutboundPolicy, TrustedDestinations},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandScope<'x> {
    Host(&'x str),
    Account(u32),
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrandKey {
    Global,
    Tenant(u32),
    Domain(u32),
}

#[derive(Default)]
pub struct BrandCache {
    entries: AHashMap<BrandKey, Arc<ResolvedBrand>>,
    generation: u64,
}

impl BrandCache {
    fn get(&self, key: BrandKey) -> Result<Arc<ResolvedBrand>, u64> {
        self.entries.get(&key).cloned().ok_or(self.generation)
    }

    fn insert(&mut self, brand: &Arc<ResolvedBrand>, generation: u64) {
        if self.generation == generation {
            self.entries.insert(brand.key, brand.clone());
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn retain(&mut self, f: impl FnMut(&BrandKey, &mut Arc<ResolvedBrand>) -> bool) {
        self.entries.retain(f);
        self.generation = self.generation.wrapping_add(1);
    }
}

pub struct ResolvedBrand {
    key: BrandKey,
    tenant_id: Option<u32>,
    texts: LevelTexts,
    links: Arc<[PublicLink]>,
    parent: Option<Arc<ResolvedBrand>>,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: AGPL-3.0-only
    locked_below: BrandFields,
    style: BrandStyle,
    // SPDX-SnippetEnd
}

pub(crate) struct LevelTexts {
    plain: BrandText,
    translations: VecMap<Locale, BrandText>,
}

pub struct BrandLevel {
    pub key: BrandKey,
    pub tenant_id: Option<u32>,
    pub brand: Brand,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: AGPL-3.0-only
    pub field_access: VecMap<BrandField, BrandFieldAccess>,
    // SPDX-SnippetEnd
    pub policy: OutboundPolicy,
}

#[derive(Debug, Clone, Copy)]
struct TextAccess {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: AGPL-3.0-only
    display_name: bool,
    // SPDX-SnippetEnd
    footer_text: bool,
    cookie_notice: bool,
    links: bool,
}

impl BrandKey {
    pub fn parse(value: &str) -> Option<Self> {
        match value.as_bytes().split_first()? {
            (b'g', []) => Some(BrandKey::Global),
            (b't', id) => parse_id(id).map(BrandKey::Tenant),
            (b'd', id) => parse_id(id).map(BrandKey::Domain),
            _ => None,
        }
    }

    pub fn write(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = match self {
            BrandKey::Global => write!(out, "g"),
            BrandKey::Tenant(id) => write!(out, "t{id}"),
            BrandKey::Domain(id) => write!(out, "d{id}"),
        };
    }
}

impl BrandLevel {
    pub fn global(branding: Branding) -> Self {
        BrandLevel {
            key: BrandKey::Global,
            tenant_id: None,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: AGPL-3.0-only
            field_access: branding.field_access,
            // SPDX-SnippetEnd
            brand: Brand {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: AGPL-3.0-only
                display_name: branding.display_name,
                logo: branding.logo,
                logo_dark: branding.logo_dark,
                icon: branding.icon,
                accent_color: branding.accent_color,
                accent_color_dark: branding.accent_color_dark,
                font: branding.font,
                corners: branding.corners,
                color_scheme: branding.color_scheme,
                hide_powered_by: branding.hide_powered_by,
                // SPDX-SnippetEnd
                footer_text: branding.footer_text,
                links: branding.links,
                cookie_notice: branding.cookie_notice,
                translations: branding.translations,
            },
            policy: OutboundPolicy::Trusted,
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: AGPL-3.0-only
    pub fn tenant(tenant_id: u32, managed: ManagedBrand) -> Self {
        let (brand, field_access) = split_managed_brand(managed);
        BrandLevel {
            key: BrandKey::Tenant(tenant_id),
            tenant_id: Some(tenant_id),
            brand,
            field_access,
            policy: OutboundPolicy::PublicOnly,
        }
    }
    // SPDX-SnippetEnd
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only
pub fn split_managed_brand(managed: ManagedBrand) -> (Brand, VecMap<BrandField, BrandFieldAccess>) {
    (
        Brand {
            display_name: managed.display_name,
            logo: managed.logo,
            logo_dark: managed.logo_dark,
            icon: managed.icon,
            accent_color: managed.accent_color,
            accent_color_dark: managed.accent_color_dark,
            font: managed.font,
            corners: managed.corners,
            color_scheme: managed.color_scheme,
            hide_powered_by: managed.hide_powered_by,
            footer_text: managed.footer_text,
            links: managed.links,
            cookie_notice: managed.cookie_notice,
            translations: managed.translations,
        },
        managed.field_access,
    )
}
// SPDX-SnippetEnd

impl ResolvedBrand {
    pub fn resolve(
        level: BrandLevel,
        parent: Option<Arc<ResolvedBrand>>,
        trusted: &Arc<TrustedDestinations>,
    ) -> Self {
        let BrandLevel {
            key,
            tenant_id,
            brand,
            field_access,
            policy,
        } = level;
        let (access, locked_below, style) = {
            let locked = parent
                .as_ref()
                .map_or(BrandFields::default(), |parent| parent.locked_below);
            let ignored = locked;
            let locked_below = locked.with_locks(&field_access);
            let style = BrandStyle::resolve(
                &brand,
                parent.as_deref().map(|parent| &parent.style),
                ignored,
                policy,
                trusted,
                key,
            );
            let access = TextAccess {
                display_name: !ignored.contains(BrandField::DisplayName),
                footer_text: !ignored.contains(BrandField::FooterText),
                cookie_notice: !ignored.contains(BrandField::CookieNotice),
                links: !ignored.contains(BrandField::Links),
            };
            (access, locked_below, style)
        };

        let links = if !access.links || brand.links.is_empty() {
            parent
                .as_ref()
                .map_or_else(|| Arc::from([]), |parent| parent.links.clone())
        } else {
            brand.links.into_iter().collect()
        };

        let mut plain = BrandText {
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: AGPL-3.0-only
            display_name: brand.display_name,
            // SPDX-SnippetEnd
            footer_text: brand.footer_text,
            cookie_notice: brand.cookie_notice,
        };
        LevelTexts::filter(&mut plain, access);
        let mut translations = VecMap::with_capacity(brand.translations.len());
        for (locale, mut text) in brand.translations.into_iter() {
            if LevelTexts::filter(&mut text, access) {
                translations.append(locale, text);
            }
        }
        let texts = LevelTexts {
            plain,
            translations,
        };
        let parent = parent.and_then(|parent| {
            if parent.texts.is_empty() {
                parent.parent.clone()
            } else {
                Some(parent)
            }
        });

        ResolvedBrand {
            key,
            tenant_id,
            texts,
            links,
            parent,
            locked_below,
            style,
        }
    }

    pub fn key(&self) -> BrandKey {
        self.key
    }

    pub fn tenant_id(&self) -> Option<u32> {
        self.tenant_id
    }

    pub fn style(&self) -> &BrandStyle {
        &self.style
    }

    pub fn locked_below(&self) -> BrandFields {
        self.locked_below
    }
    // SPDX-SnippetEnd

    pub fn hide_powered_by(&self) -> bool {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: AGPL-3.0-only
        return self.style.hide_powered_by;
        // SPDX-SnippetEnd
    }

    fn levels(&self) -> impl Iterator<Item = &ResolvedBrand> {
        std::iter::successors(Some(self), |brand| brand.parent.as_deref())
    }
}

impl LevelTexts {
    fn filter(text: &mut BrandText, access: TextAccess) -> bool {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: AGPL-3.0-only
        retain_text(&mut text.display_name, access.display_name);
        // SPDX-SnippetEnd
        retain_text(&mut text.footer_text, access.footer_text);
        retain_text(&mut text.cookie_notice, access.cookie_notice);
        !is_empty_text(text)
    }

    fn is_empty(&self) -> bool {
        is_empty_text(&self.plain) && self.translations.is_empty()
    }
}

fn is_empty_text(text: &BrandText) -> bool {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: AGPL-3.0-only
    if text.display_name.is_some() {
        return false;
    }
    // SPDX-SnippetEnd
    text.footer_text.is_none() && text.cookie_notice.is_none()
}

fn retain_text(value: &mut Option<String>, allowed: bool) {
    if !allowed
        || value
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
    {
        *value = None;
    }
}

fn parse_id(id: &[u8]) -> Option<u32> {
    match id {
        [b'0'] => Some(0),
        [b'1'..=b'9', ..] => std::str::from_utf8(id).ok()?.parse().ok(),
        _ => None,
    }
}

impl Server {
    pub async fn brand(&self, scope: BrandScope<'_>) -> trc::Result<Arc<ResolvedBrand>> {
        let key = self.brand_key(scope).await?;
        self.brand_by_key(key).await
    }

    pub async fn brand_key(&self, scope: BrandScope<'_>) -> trc::Result<BrandKey> {
        match scope {
            BrandScope::Host(host) => self.brand_key_for_host(host).await,
            BrandScope::Account(account_id) => {
                let Some(account) = self.try_account(account_id).await? else {
                    return Ok(BrandKey::Global);
                };
                if let Some(address) = account.addresses.first() {
                    return Ok(BrandKey::Domain(address.domain_id));
                }
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: AGPL-3.0-only
                if let Some(tenant_id) = account.id_tenant {
                    return Ok(BrandKey::Tenant(tenant_id));
                }
                // SPDX-SnippetEnd
                Ok(BrandKey::Global)
            }
            BrandScope::Global => Ok(BrandKey::Global),
        }
    }

    async fn brand_key_for_host(&self, host: &str) -> trc::Result<BrandKey> {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return Ok(BrandKey::Global);
        }
        if let Some(domain) = self.domain(host).await? {
            return Ok(BrandKey::Domain(domain.id));
        }
        if let Some(registrable) = psl::domain_str(host).filter(|name| *name != host)
            && let Some(domain) = self.domain(registrable).await?
        {
            return Ok(BrandKey::Domain(domain.id));
        }
        Ok(BrandKey::Global)
    }

    pub async fn brand_by_key(&self, key: BrandKey) -> trc::Result<Arc<ResolvedBrand>> {
        let generation = match self.cached_brand(key) {
            Ok(brand) => return Ok(brand),
            Err(generation) => generation,
        };

        let global = match self.cached_brand(BrandKey::Global) {
            Ok(global) => global,
            Err(_) => {
                let branding = self
                    .registry()
                    .object::<Branding>(Id::singleton())
                    .await
                    .caused_by(trc::location!())?
                    .unwrap_or_default();
                self.cache_brand(
                    ResolvedBrand::resolve(
                        BrandLevel::global(branding),
                        None,
                        &self.core.network.tenant_trusted_destinations,
                    ),
                    generation,
                )
            }
        };

        match key {
            BrandKey::Global => Ok(global),
            BrandKey::Tenant(tenant_id) => self.tenant_brand(tenant_id, global, generation).await,
            BrandKey::Domain(domain_id) => {
                let Some(domain) = self
                    .registry()
                    .object::<Domain>(domain_id.into())
                    .await
                    .caused_by(trc::location!())?
                else {
                    return Ok(global);
                };
                let tenant_id = domain.member_tenant_id.map(|id| id.document_id());
                let (parent, policy) = match tenant_id {
                    Some(tenant_id) => (
                        self.tenant_brand(tenant_id, global, generation).await?,
                        OutboundPolicy::PublicOnly,
                    ),
                    None => (global, OutboundPolicy::Trusted),
                };

                Ok(self.cache_brand(
                    ResolvedBrand::resolve(
                        BrandLevel {
                            key,
                            tenant_id,
                            brand: domain.branding,
                            field_access: VecMap::new(),
                            policy,
                        },
                        Some(parent),
                        &self.core.network.tenant_trusted_destinations,
                    ),
                    generation,
                ))
            }
        }
    }

    async fn tenant_brand(
        &self,
        tenant_id: u32,
        global: Arc<ResolvedBrand>,
        generation: u64,
    ) -> trc::Result<Arc<ResolvedBrand>> {
        let key = BrandKey::Tenant(tenant_id);
        if let Ok(brand) = self.cached_brand(key) {
            return Ok(brand);
        }
        if let Some(tenant) = self
            .registry()
            .object::<Tenant>(tenant_id.into())
            .await
            .caused_by(trc::location!())?
        {
            return Ok(self.cache_brand(
                ResolvedBrand::resolve(
                    BrandLevel::tenant(tenant_id, tenant.branding),
                    Some(global),
                    &self.core.network.tenant_trusted_destinations,
                ),
                generation,
            ));
        }
        Ok(global)
    }

    fn cached_brand(&self, key: BrandKey) -> Result<Arc<ResolvedBrand>, u64> {
        self.inner.data.brands.lock().get(key)
    }

    fn cache_brand(&self, brand: ResolvedBrand, generation: u64) -> Arc<ResolvedBrand> {
        let brand = Arc::new(brand);
        self.inner.data.brands.lock().insert(&brand, generation);
        brand
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/brand/tests.rs"]
mod tests;
