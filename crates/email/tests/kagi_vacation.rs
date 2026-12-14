/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use email::sieve::{
    SeenIdHash,
    rules::{ManagedRule, ManagedScript, SenderListKind, VacationResponse},
};
use registry::schema::structs::{MailRule, MailRuleActions, MailRuleCondition};
use sieve::{
    Arena, Compiler, Context, Envelope, Handler, MessageSource, Reply, Runtime, SieveAction,
    SpamStatus,
};

#[test]
fn vacation_addresses_and_schedule_round_trip() {
    for (enabled, address) in [
        (true, Some("a+${name}@example.org")),
        (false, Some("a+${name}@example.org")),
        (true, Some("*")),
        (true, None),
    ] {
        let mut script = ManagedScript::default();
        script.set_vacation(VacationResponse {
            is_enabled: enabled,
            kagi_address: address.map(str::to_string),
            skip_screened: address.is_some() && address != Some("*"),
            from_date: Some(1_800_000_000),
            to_date: Some(1_800_086_399),
            text_body: Some("Away".to_string()),
            html_body: Some("<p>Away</p>".to_string()),
            ..Default::default()
        });

        let compiled = Compiler::new()
            .compile(script.emit(None, &[], None).as_bytes())
            .unwrap();
        let mut reopened = ManagedScript::decode(&compiled).unwrap();
        assert_eq!(reopened, script);

        // Mail rule edits load the stored script, edit only the rules, and emit it again.
        let mut rule = MailRule {
            name: "Away rule".to_string(),
            actions: MailRuleActions {
                discard: true,
                ..Default::default()
            },
            ..Default::default()
        };
        rule.conditions.match_all.push(MailRuleCondition::IsAway);
        reopened.upsert(ManagedRule { id: 1, rule }).unwrap();

        let compiled = Compiler::new()
            .compile(reopened.emit(None, &[], None).as_bytes())
            .unwrap();
        let saved = ManagedScript::decode(&compiled).unwrap();
        assert_eq!(saved, reopened);
        assert_eq!(saved.vacation, script.vacation);
    }
}

#[test]
fn enabled_rules_exclude_vacation_and_disabled_filters() {
    let mut script = ManagedScript::default();
    script.set_vacation(VacationResponse {
        is_enabled: true,
        ..Default::default()
    });
    let mut rule = MailRule {
        name: "Away rule".to_string(),
        is_enabled: false,
        actions: MailRuleActions {
            discard: true,
            ..Default::default()
        },
        ..Default::default()
    };
    rule.conditions.match_all.push(MailRuleCondition::IsAway);
    script
        .upsert(ManagedRule {
            id: 1,
            rule: rule.clone(),
        })
        .unwrap();
    assert!(script.runs_anything());
    assert!(!script.has_enabled_rules());
    rule.is_enabled = true;
    script.upsert(ManagedRule { id: 1, rule }).unwrap();
    assert!(script.has_enabled_rules());

    for kind in [SenderListKind::Safe, SenderListKind::Blocked] {
        let mut script = ManagedScript::default();
        script
            .senders_mut(kind)
            .insert("sender@example.org")
            .unwrap();
        assert!(script.has_enabled_rules());
    }
}

#[derive(Default)]
struct VacationChecks {
    duplicate_keys: Vec<(String, u64)>,
    replies: usize,
}

impl<'x> Handler<'x> for VacationChecks {
    fn duplicate_id(&mut self, _: &Context<'x>, id: &str, expiry: u64, _: bool) -> Reply<bool> {
        self.duplicate_keys.push((id.to_string(), expiry));
        Reply::Ready(false)
    }

    fn action(&mut self, _: &Context<'x>, action: SieveAction<'x>) -> Reply<()> {
        if matches!(
            action,
            SieveAction::SendMessage {
                source: MessageSource::Vacation,
                ..
            }
        ) {
            self.replies += 1;
        }
        Reply::Ready(())
    }
}

#[test]
fn vacation_matches_the_envelope_and_keeps_other_intervals() {
    for (address, envelope_to, enabled, expected_expiry) in [
        (
            Some("primary@example.org"),
            "Primary@example.org",
            true,
            Some(86_400),
        ),
        (Some("primary@example.org"), "alias@example.org", true, None),
        (Some("*"), "alias@example.org", true, Some(86_400)),
        (Some("*"), "alias@example.org", false, None),
        (None, "alias@example.org", true, Some(30 * 86_400)),
    ] {
        let mut script = ManagedScript::default();
        script.set_vacation(VacationResponse {
            is_enabled: enabled,
            kagi_address: address.map(str::to_string),
            ..Default::default()
        });

        let compiled = Compiler::new()
            .compile(script.emit(None, &[], None).as_bytes())
            .unwrap();
        let runtime = Runtime::new();
        let mut arena = Arena::new();
        let mut context = runtime.filter(
            b"From: sender@example.net\r\nTo: primary@example.org\r\n\r\nHi",
            &compiled,
            &mut arena,
        );
        context.set_user_address("primary@example.org");
        context.set_envelope(Envelope::To, envelope_to);
        context.set_envelope(Envelope::From, "sender@example.net");
        context.set_spam_status(SpamStatus::Ham);
        let mut checks = VacationChecks::default();

        context.run(&mut checks).unwrap();

        assert_eq!(checks.replies, usize::from(expected_expiry.is_some()));
        assert_eq!(checks.duplicate_keys.len(), checks.replies);
        assert_eq!(
            checks.duplicate_keys.first().map(|(_, expiry)| *expiry),
            expected_expiry
        );
        if let Some((id, _)) = checks.duplicate_keys.first() {
            let first = SeenIdHash::for_script(1, id, true);
            let second = SeenIdHash::for_script(2, id, true);
            if address.is_some() {
                assert!(id.ends_with("kagi-autoresponder"));
                assert_eq!(first, second);
                assert_eq!(
                    first,
                    SeenIdHash::for_script(2, &format!("{id}:skip-screened"), true)
                );
                assert_ne!(first, SeenIdHash::for_script(1, id, false));
            } else {
                assert_ne!(first, second);
            }
            assert_ne!(
                SeenIdHash::for_script(1, id, false),
                SeenIdHash::for_script(2, id, false)
            );
        }
    }
}
