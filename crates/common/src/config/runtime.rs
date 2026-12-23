/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

pub use crate::config::mailstore::spamfilter::AI_TAG_PREFIX;

use crate::{
    Core, Server,
    ai::{
        AiCategory, AiClassifier, AiModel, AiSignal, AiVerdict, BreakerPolicy, PreparedClassifier,
        VerbalConfidence,
    },
    expr::if_block::{BootstrapExprExt, IfBlock},
    storage::retention::DeletedItemsRetention,
    telemetry::alerts::channel::{
        AlertChannelBuilder, GatewayChannel, GotifyChannel, NtfyChannel, PagerDutyChannel,
        WebhookChannel,
    },
};
use ahash::AHashSet;
use compact_str::CompactString;
use registry::{
    schema::{
        enums::{self, AccountType, TenantStorageQuota},
        prelude::{ObjectType, Property},
        structs::{self, Alert, DataRetention, SpamAi, SpamAiProperties},
    },
    types::{EnumImpl, id::ObjectId},
};
use std::{sync::Arc, time::Duration};
use store::{
    registry::{RegistryObjectCounter, RegistryQuery, bootstrap::Bootstrap},
    roaring::RoaringBitmap,
};
use trc::{AddContext, MetricType};
use utils::cron::SimpleCron;

#[derive(Debug, Clone, Copy)]
pub struct TenantQuotaReached {
    pub limit: u32,
    pub objects: &'static str,
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub deleted_items_retention: DeletedItemsRetention,
    pub deleted_accounts_retention: Option<Duration>,
    pub trace_retention: Option<Duration>,
    pub metrics_retention: Option<Duration>,
    pub metrics_interval: SimpleCron,
    pub metrics_alerts: Vec<MetricAlert>,
    pub ai_models: Vec<Arc<AiModel>>,
    pub spam_ai: Option<Arc<SpamAiConfig>>,
}

pub struct SpamAiConfig {
    pub mode: SpamAiMode,
    pub condition: IfBlock,
    pub tiers: Box<[SpamAiTier]>,
    pub classifier: Arc<AiClassifier>,
    pub category_tags: Box<[[CompactString; 3]]>,
    pub signal_tags: Box<[CompactString]>,
    pub buckets: SpamAiBuckets,
    pub add_header: bool,
    pub input: SpamAiInput,
    pub deadline: Duration,
    pub breaker: BreakerPolicy,
    pub learn: Option<SpamAiLearn>,
    pub web_search: SpamAiWebSearch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamAiMode {
    Automatic,
    Shadow,
}

pub struct SpamAiTier {
    pub classifier: PreparedClassifier,
    pub escalate_below: f32,
    pub escalate_on: Box<[u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpamAiBuckets {
    pub high: f32,
    pub medium: f32,
    pub uncertain_below: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpamAiInput {
    pub max_input_chars: usize,
    pub max_links: usize,
    pub max_attachments: usize,
    pub trim_quotes: bool,
    pub include_auth: bool,
    pub include_links: bool,
    pub include_attachments: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpamAiLearn {
    pub min_probability: f32,
    pub sample_rate: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamAiWebSearch {
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamAiBucket {
    High,
    Medium,
    Low,
}

pub const AI_TAG_UNCERTAIN: &str = "AI_UNCERTAIN";
pub const AI_TAG_ERROR: &str = "AI_ERROR";
pub const AI_SIGNAL_THRESHOLD: f32 = 0.5;

impl SpamAiBuckets {
    pub fn bucket(&self, probability: f32) -> SpamAiBucket {
        if probability >= self.high {
            SpamAiBucket::High
        } else if probability >= self.medium {
            SpamAiBucket::Medium
        } else {
            SpamAiBucket::Low
        }
    }
}

impl SpamAiBucket {
    pub fn index(self) -> usize {
        match self {
            SpamAiBucket::High => 0,
            SpamAiBucket::Medium => 1,
            SpamAiBucket::Low => 2,
        }
    }
}

impl SpamAiConfig {
    pub fn is_uncertain(&self, verdict: &AiVerdict) -> bool {
        verdict.confidence < self.buckets.uncertain_below
    }

    pub fn should_escalate(&self, tier: &SpamAiTier, verdict: &AiVerdict) -> bool {
        self.is_uncertain(verdict)
            || verdict.confidence < tier.escalate_below
            || self.buckets.bucket(verdict.probability) == SpamAiBucket::Low
            || tier.escalate_on.contains(&verdict.category)
    }

    pub fn verdict_tags(&self, verdict: &AiVerdict, tags: &mut Vec<CompactString>) {
        if self.is_uncertain(verdict) {
            tags.push(CompactString::const_new(AI_TAG_UNCERTAIN));
        } else if let Some(tag) =
            self.category_tag(verdict.category, self.buckets.bucket(verdict.probability))
        {
            tags.push(tag.clone());
        }
        for (signal, probability) in verdict.signals.iter() {
            if *probability >= AI_SIGNAL_THRESHOLD
                && let Some(tag) = self.signal_tag(*signal)
            {
                tags.push(tag.clone());
            }
        }
    }

    pub fn category_name(&self, category: u8) -> &str {
        self.classifier
            .categories
            .get(usize::from(category))
            .map_or("unknown", |category| category.name.as_ref())
    }

    pub fn category_tag(&self, category: u8, bucket: SpamAiBucket) -> Option<&CompactString> {
        self.category_tags
            .get(usize::from(category))
            .and_then(|tags| tags.get(bucket.index()))
    }

    pub fn signal_tag(&self, signal: u8) -> Option<&CompactString> {
        self.signal_tags.get(usize::from(signal))
    }

    pub fn parse(
        bp: &mut Bootstrap,
        models: &[Arc<AiModel>],
        properties: SpamAiProperties,
    ) -> Option<Self> {
        let id = ObjectType::SpamAi.singleton();
        let condition = bp.compile_expr(id, &properties.ctx_condition());
        let classifier = Arc::new(AiClassifier {
            instructions: properties.instructions.into_boxed_str(),
            categories: properties
                .categories
                .iter()
                .map(|category| AiCategory {
                    name: category.name.as_str().into(),
                    description: category.description.as_str().into(),
                    includes: category
                        .includes
                        .iter()
                        .map(|include| include.as_str().into())
                        .collect(),
                })
                .collect(),
            signals: properties
                .signals
                .iter()
                .map(|signal| AiSignal {
                    name: signal.name.as_str().into(),
                    question: signal.question.as_str().into(),
                })
                .collect(),
            explanation: properties.explanation,
            verbal: VerbalConfidence {
                high: properties.verbal_high.into_inner() as f32,
                medium: properties.verbal_medium.into_inner() as f32,
                low: properties.verbal_low.into_inner() as f32,
            },
        });
        if let Err(err) = classifier.validate() {
            bp.build_error(id, format!("Invalid AI classifier definition: {err:?}"));
            return None;
        }
        let category_tags = classifier
            .categories
            .iter()
            .map(|category| {
                ["_HIGH", "_MEDIUM", "_LOW"].map(|suffix| ai_tag(&category.name, suffix))
            })
            .collect::<Box<[_]>>();
        let signal_tags = classifier
            .signals
            .iter()
            .map(|signal| ai_tag(&signal.name, ""))
            .collect::<Box<[_]>>();
        if let Some(tag) = duplicate_tag(&category_tags, &signal_tags) {
            bp.build_error(
                id,
                format!("AI classifier names produce the tag {tag} more than once"),
            );
            return None;
        }

        let mut tiers = Vec::with_capacity(properties.tiers.len());
        for tier in properties.tiers.iter() {
            let Some(model) = models
                .iter()
                .find(|model| model.id == tier.model_id.id())
                .cloned()
            else {
                bp.build_error(id, format!("AI model {:?} not found", tier.model_id.id()));
                return None;
            };
            let mut escalate_on = Vec::with_capacity(tier.escalate_on.len());
            for name in tier.escalate_on.iter() {
                match classifier.category_index(name) {
                    Some(category) => escalate_on.push(category),
                    None => bp
                        .build_warning(id, format!("Unknown escalation category {name:?} ignored")),
                }
            }
            let classifier = match PreparedClassifier::new(model, classifier.clone()) {
                Ok(classifier) => classifier,
                Err(err) => {
                    bp.build_error(id, format!("Unable to prepare AI classifier: {err}"));
                    return None;
                }
            };
            tiers.push(SpamAiTier {
                classifier,
                escalate_below: tier.escalate_below.into_inner() as f32,
                escalate_on: escalate_on.into_boxed_slice(),
            });
        }
        if tiers.is_empty() {
            bp.build_error(id, "The AI classifier requires at least one model tier");
            return None;
        }

        Some(SpamAiConfig {
            mode: match properties.mode {
                enums::SpamAiMode::Automatic => SpamAiMode::Automatic,
                enums::SpamAiMode::Shadow => SpamAiMode::Shadow,
            },
            condition,
            tiers: tiers.into_boxed_slice(),
            category_tags,
            signal_tags,
            classifier,
            buckets: SpamAiBuckets {
                high: properties.bucket_high.into_inner() as f32,
                medium: properties.bucket_medium.into_inner() as f32,
                uncertain_below: properties.uncertain_below.into_inner() as f32,
            },
            add_header: properties.add_header,
            input: SpamAiInput {
                max_input_chars: usize::try_from(properties.max_input_chars).unwrap_or(usize::MAX),
                max_links: usize::try_from(properties.max_links).unwrap_or(usize::MAX),
                max_attachments: usize::try_from(properties.max_attachments).unwrap_or(usize::MAX),
                trim_quotes: properties.trim_quotes,
                include_auth: properties.include_auth,
                include_links: properties.include_links,
                include_attachments: properties.include_attachments,
            },
            deadline: properties.deadline.into_inner(),
            breaker: BreakerPolicy {
                threshold: u32::try_from(properties.breaker_threshold).unwrap_or(u32::MAX),
                cooldown: properties.breaker_cooldown.into_inner(),
            },
            learn: match properties.learn {
                structs::SpamAiLearn::Enable(learn) => Some(SpamAiLearn {
                    min_probability: learn.min_probability.into_inner() as f32,
                    sample_rate: learn.sample_rate.into_inner() as f32,
                }),
                structs::SpamAiLearn::Disable => None,
            },
            web_search: match properties.web_search {
                structs::SpamAiWebSearch::Disable => SpamAiWebSearch::Disabled,
            },
        })
    }
}

#[derive(Clone, Debug)]
pub struct MetricAlert {
    pub id: ObjectId,
    pub condition: IfBlock,
    pub method: Vec<AlertMethod>,
}

#[derive(Clone, Debug)]
pub enum AlertMethod {
    Email {
        from_name: Option<String>,
        from_addr: String,
        to: Vec<String>,
        subject: AlertContent,
        body: AlertContent,
    },
    Event {
        message: Option<AlertContent>,
    },
    Gateway(Box<GatewayChannel>),
    Webhook(Box<WebhookChannel>),
    Ntfy(Box<NtfyChannel>),
    Gotify(Box<GotifyChannel>),
    PagerDuty(Box<PagerDutyChannel>),
}

#[derive(Clone, Debug)]
pub struct AlertContent(pub Vec<AlertContentToken>);

#[derive(Clone, Debug)]
pub enum AlertContentToken {
    Text(String),
    Metric(MetricType),
}

impl AlertContent {
    pub(crate) fn new(value: &str) -> Self {
        let mut tokens = Vec::new();
        let mut value = value.chars().peekable();
        let mut buf = String::new();

        while let Some(ch) = value.next() {
            if ch == '%' && value.peek() == Some(&'{') {
                value.next();

                let mut var_name = String::new();
                let mut found_curly = false;

                for ch in value.by_ref() {
                    if ch == '}' {
                        found_curly = true;
                        break;
                    }
                    var_name.push(ch);
                }

                if found_curly && value.peek() == Some(&'%') {
                    value.next();
                    if let Some(event_type) =
                        MetricType::parse(&var_name).map(AlertContentToken::Metric)
                    {
                        if !buf.is_empty() {
                            tokens.push(AlertContentToken::Text(std::mem::take(&mut buf)));
                        }
                        tokens.push(event_type);
                    } else {
                        buf.push('%');
                        buf.push('{');
                        buf.push_str(&var_name);
                        buf.push('}');
                        buf.push('%');
                    }
                } else {
                    buf.push('%');
                    buf.push('{');
                    buf.push_str(&var_name);
                }
            } else {
                buf.push(ch);
            }
        }

        if !buf.is_empty() {
            tokens.push(AlertContentToken::Text(buf));
        }

        AlertContent(tokens)
    }
}

impl RuntimeConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let dr = bp.setting_infallible::<DataRetention>().await;

        let mut ai_models = Vec::new();
        for model in bp.list_infallible::<structs::AiModel>().await {
            if let Some(model) = AiModel::build(bp, model.id, model.object).await {
                ai_models.push(Arc::new(model));
            }
        }

        let spam_ai = match bp.setting_infallible::<SpamAi>().await {
            SpamAi::Enable(properties) => {
                SpamAiConfig::parse(bp, &ai_models, properties).map(Arc::new)
            }
            SpamAi::Disable => None,
        };

        let mut runtime = RuntimeConfig {
            deleted_items_retention: DeletedItemsRetention {
                email: dr.archive_deleted_emails_for.map(|r| r.into_inner()),
                calendar_event: dr.archive_deleted_events_for.map(|r| r.into_inner()),
                contact_card: dr.archive_deleted_contacts_for.map(|r| r.into_inner()),
                file_node: dr.archive_deleted_files_for.map(|r| r.into_inner()),
                sieve_script: dr.archive_deleted_scripts_for.map(|r| r.into_inner()),
            },
            deleted_accounts_retention: dr
                .archive_deleted_accounts_for
                .map(|retention| retention.into_inner()),
            metrics_alerts: Default::default(),
            ai_models,
            spam_ai,
            trace_retention: dr.hold_traces_for.map(|d| d.into_inner()),
            metrics_retention: dr.hold_metrics_for.map(|d| d.into_inner()),
            metrics_interval: dr.metrics_collection_interval.into(),
        };

        // Parse metric alerts
        let mut channels = AlertChannelBuilder::default();
        for alert in bp.list_infallible::<Alert>().await {
            let id = alert.id;
            let alert = alert.object;

            if !alert.enable {
                continue;
            }
            let condition = bp.compile_expr(id, &alert.ctx_condition());
            let condition = IfBlock::new(
                condition.id,
                condition.property,
                Box::default(),
                condition.default,
            );
            let mut method = Vec::with_capacity(2);
            if let Some(channel) = channels.build(bp, id, alert.channel).await {
                method.push(channel);
            }
            if let structs::AlertEvent::Enabled(alert) = alert.event_alert {
                method.push(AlertMethod::Event {
                    message: alert.event_message.as_deref().map(AlertContent::new),
                });
            }

            runtime.metrics_alerts.push(MetricAlert {
                id,
                condition,
                method,
            });
        }

        runtime
    }

    pub fn ai_model(&self, name: &str) -> Option<&Arc<AiModel>> {
        if name.is_empty() && self.ai_models.len() == 1 {
            self.ai_models.first()
        } else {
            self.ai_models.iter().find(|model| &*model.name == name)
        }
    }

    pub fn ai_model_by_id(&self, id: u64) -> Option<&Arc<AiModel>> {
        self.ai_models.iter().find(|model| model.id == id)
    }
}

impl Core {
    pub fn ai_model(&self, name: &str) -> Option<&Arc<AiModel>> {
        self.runtime.ai_model(name)
    }

    pub fn ai_model_by_id(&self, id: u64) -> Option<&Arc<AiModel>> {
        self.runtime.ai_model_by_id(id)
    }
}

impl Server {
    pub async fn tenant_quota_reached(
        &self,
        tenant_id: u32,
        quota: TenantStorageQuota,
    ) -> trc::Result<Option<TenantQuotaReached>> {
        let (object_type, type_filter, objects) = match quota {
            TenantStorageQuota::MaxAccounts => (
                ObjectType::Account,
                &[AccountType::User, AccountType::Resource][..],
                "accounts",
            ),
            TenantStorageQuota::MaxGroups => {
                (ObjectType::Account, &[AccountType::Group][..], "groups")
            }
            TenantStorageQuota::MaxDomains => (ObjectType::Domain, &[][..], "domains"),
            TenantStorageQuota::MaxMailingLists => {
                (ObjectType::MailingList, &[][..], "mailing lists")
            }
            TenantStorageQuota::MaxRoles => (ObjectType::Role, &[][..], "roles"),
            TenantStorageQuota::MaxOauthClients => {
                (ObjectType::OAuthClient, &[][..], "OAuth clients")
            }
            TenantStorageQuota::MaxDkimKeys => (ObjectType::DkimSignature, &[][..], "DKIM keys"),
            TenantStorageQuota::MaxDnsServers => (ObjectType::DnsServer, &[][..], "DNS servers"),
            TenantStorageQuota::MaxDirectories => (ObjectType::Directory, &[][..], "directories"),
            TenantStorageQuota::MaxAcmeProviders => {
                (ObjectType::AcmeProvider, &[][..], "ACME providers")
            }
            TenantStorageQuota::MaxVideoProviders => {
                (ObjectType::VideoProvider, &[][..], "video providers")
            }
            TenantStorageQuota::MaxDiskQuota => return Ok(None),
        };

        let tenant = self.tenant(tenant_id).await.caused_by(trc::location!())?;
        let Some(limit) = tenant
            .quota_objects
            .as_ref()
            .map(|quotas| quotas.get(quota))
            .filter(|limit| *limit != u32::MAX)
        else {
            return Ok(None);
        };

        let count = if type_filter.is_empty() {
            self.registry()
                .query::<RegistryObjectCounter>(
                    RegistryQuery::new(object_type).with_tenant(tenant_id.into()),
                )
                .await
                .caused_by(trc::location!())?
                .0 as u64
        } else {
            let mut count = 0;
            for account_type in type_filter {
                count += self
                    .registry()
                    .query::<RoaringBitmap>(
                        RegistryQuery::new(object_type)
                            .with_tenant(tenant_id.into())
                            .equal(Property::Type, account_type.to_id()),
                    )
                    .await
                    .caused_by(trc::location!())?
                    .len();
            }
            count
        };

        Ok((count >= u64::from(limit)).then_some(TenantQuotaReached { limit, objects }))
    }
}

fn duplicate_tag<'x>(
    category_tags: &'x [[CompactString; 3]],
    signal_tags: &'x [CompactString],
) -> Option<&'x str> {
    let mut seen = AHashSet::with_capacity(category_tags.len() * 3 + signal_tags.len() + 2);
    seen.insert(AI_TAG_UNCERTAIN);
    seen.insert(AI_TAG_ERROR);
    category_tags
        .iter()
        .flatten()
        .chain(signal_tags)
        .map(CompactString::as_str)
        .find(|tag| !seen.insert(*tag))
}

fn ai_tag(name: &str, suffix: &str) -> CompactString {
    let mut tag = CompactString::with_capacity(AI_TAG_PREFIX.len() + name.len() + suffix.len());
    tag.push_str(AI_TAG_PREFIX);
    tag.extend(name.chars().map(|ch| {
        if ch.is_ascii_alphanumeric() {
            ch.to_ascii_uppercase()
        } else {
            '_'
        }
    }));
    tag.push_str(suffix);
    tag
}
