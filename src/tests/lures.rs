//! The "something is wrong with your mailbox" lure, and the ordinary mail
//! that must not be mistaken for it.
//!
//! The fixture is a real message with its addresses replaced: sent from a
//! mailbox somebody had broken into, so every authentication check passes, and
//! written in numbered entities, so nothing that searches the markup finds a
//! word of it. The checks this module was built with gave it 50.

use super::*;
use crate::facts;
use crate::rules::{RuleSet, Verdict};

fn judged(content: &str) -> Verdict {
    let mail = mailparse::parse_mail(content.as_bytes()).expect("a message");
    let verdict = RuleSet::builtin().evaluate(&facts::gather(&mail));
    assert!(verdict.problems.is_empty(), "{:?}", verdict.problems);
    verdict
}

fn ids(v: &Verdict) -> Vec<&str> {
    v.hits.iter().map(|h| h.id.as_str()).collect()
}

/// An authenticated HTML message from `from`, to the analyst, saying `html`.
fn html_mail(from: &str, subject: &str, html: &str) -> String {
    format!(
        "From: {from}\r\n\
         To: analyst@example.org\r\n\
         Subject: {subject}\r\n\
         Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         \r\n\
         {html}\r\n"
    )
}

const ANNA: &str = "Anna <anna@partner.example>";

#[test]
fn the_mailbox_lure_is_seen_for_what_it_is() {
    let v = judged(&mailbox_lure());
    assert_eq!(v.score, 100);
    for id in [
        "sender.reply_to",
        "sender.names_recipient_domain",
        "sender.brand_in_name",
        "sender.symbol_for_letter",
        "link.page_on_file_storage",
        "text.mailbox_threat",
        "text.recipient_in_subject",
        "filter.blocklisted",
    ] {
        assert!(ids(&v).contains(&id), "{id} did not fire: {:?}", ids(&v));
    }
    // It passed every check a forgery fails; none of this is about that.
    assert!(!ids(&v).iter().any(|id| id.starts_with("auth.")));
    // The new rules alone are enough to condemn it.
    let new: u32 = v
        .hits
        .iter()
        .filter(|h| !matches!(h.id.as_str(), "sender.reply_to" | "sender.names_recipient_domain" | "text.pressure"))
        .map(|h| h.pts)
        .sum();
    assert!(new >= 100, "the rules written for it give {new}");

    // And the analyst is told so, in their own language.
    let a = scanned("lure_view", &mailbox_lure());
    let uk = a.render_dashboard(false, false, "uk").to_string();
    assert!(uk.contains("100/100"), "{uk}");
    assert!(uk.contains("Ім'я відправника видає його за поштовий сервіс"), "{uk}");
    assert!(uk.contains("безкоштовному файловому сховищі"), "{uk}");
}

/// The words are in the message whether or not the markup spells them.
#[test]
fn words_written_as_entities_are_still_words() {
    let said = "Будь ласка, підтвердьте свої облікові дані. ТЕРМІНОВО.";
    let link = "<a href=\"https://example.net/go\">open</a>";
    let plain = judged(&html_mail(ANNA, "s", &format!("<p>{said}</p>{link}")));
    let hidden = judged(&html_mail(ANNA, "s", &format!("<p>{}</p>{link}", as_entities(said))));
    assert_eq!(ids(&plain), vec!["text.pressure", "text.credential_ask"]);
    assert_eq!(ids(&hidden), ids(&plain));
    assert_eq!(hidden.score, plain.score);
}

/// Words in the markup are not words in the message: a class called
/// `account-password` is not a request for either.
#[test]
fn what_the_markup_is_called_is_not_what_the_message_says() {
    let v = judged(&html_mail(
        ANNA,
        "s",
        "<div class=\"confirm-account-password\" title=\"терміново\">See you at one.</div>\
         <a href=\"https://example.net/menu\">the menu</a>",
    ));
    assert_eq!(v.score, 0, "{:?}", ids(&v));
}

#[test]
fn a_page_in_a_storage_bucket_is_a_login_form_without_a_site() {
    let page = |url: &str| ids(&judged(&html_mail(ANNA, "s", &format!("<a href=\"{url}\">open</a>")))).join(",");
    for url in [
        "https://firebasestorage.googleapis.com/v0/b/x.appspot.com/o/index.html?alt=media&amp;token=1",
        "https://storage.googleapis.com/some-bucket/secure/Login.HTM",
        "https://acct.blob.core.windows.net/web/doc.html",
        "https://my-bucket.s3.amazonaws.com/portal/index.shtml",
        "https://pub-0123.r2.dev/verify.html#x",
    ] {
        assert_eq!(page(url), "link.page_on_file_storage", "{url}");
    }
    // A file kept there is a file: where half the internet keeps its PDFs.
    for url in [
        "https://storage.googleapis.com/some-bucket/annual-report.pdf",
        "https://firebasestorage.googleapis.com/v0/b/x.appspot.com/o/photo.png?alt=media",
        "https://my-bucket.s3.amazonaws.com/releases/",
        // And a page on somebody's own site is a page.
        "https://www.example.net/docs/index.html",
        "https://notfirebasestorage.googleapis.com.example.net/o/index.html",
    ] {
        assert_eq!(page(url), "", "{url}");
    }
}

#[test]
fn free_hosting_is_worth_a_little_and_no_more() {
    let v = judged(&html_mail(ANNA, "s", "Our docs moved: <a href=\"https://project.github.io/docs/\">here</a>"));
    assert_eq!(ids(&v), vec!["link.free_app_hosting"]);
    assert!(v.score <= 30, "an honest link to free hosting still reads as low risk: {}", v.score);
    assert_eq!(judged(&html_mail(ANNA, "s", "<a href=\"https://github.com/project\">here</a>")).score, 0);
}

#[test]
fn a_mail_service_s_name_on_somebody_else_s_address() {
    let named = |from: &str| ids(&judged(&html_mail(from, "s", "hello"))).contains(&"sender.brand_in_name");
    for from in [
        "Zimbra Inc <m.user@university.example>",
        "Z!mbra  Inc <m.user@university.example>",
        "\"M1crosoft Account Team\" <security@outlook.com>",
        // The first letter is Cyrillic.
        "\u{43c}icrosoft 365 <noreply@mailer.example>",
        "Webmail Administrator <admin@shop.example>",
        "OUTLOOK <it@partner.example>",
    ] {
        assert!(named(from), "{from}");
    }
    for from in [
        "Zimbra <notifications@zimbra.com>",
        "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>",
        // Your own IT department writes under these names too.
        "Zimbra Admin <admin@example.org>",
        "Outlook <postmaster@mail.example.org>",
        "Anna Kovalenko <anna@partner.example>",
        "<anna@outlook.com>",
    ] {
        assert!(!named(from), "{from} is ordinary");
    }
}

#[test]
fn a_mark_where_a_letter_belongs() {
    let swapped = |from: &str, reply: &str| {
        let message = html_mail(from, "s", "hello").replace("To: ", &format!("Reply-To: {reply}\r\nTo: "));
        ids(&judged(&message)).contains(&"sender.symbol_for_letter")
    };
    assert!(swapped("Z!mbra Inc <a@partner.example>", "a@partner.example"));
    assert!(swapped("Support <a@partner.example>", "norep!y@partner.example"));
    assert!(swapped("Pa$$word Desk <a@partner.example>", "a@partner.example"));
    assert!(swapped("He|pdesk <he|p@partner.example>", "a@partner.example"));
    for from in [
        "Yahoo! Mail <a@partner.example>",
        "Anna O'Brien <a@partner.example>",
        "AT&T Billing <a@partner.example>",
        "Jean-Luc <jean-luc.p_1@partner.example>",
        "Sale! Today only <a@partner.example>",
        "C++ Weekly <a@partner.example>",
        "Price: $40 <a@partner.example>",
    ] {
        assert!(!swapped(from, "a@partner.example"), "{from} is ordinary");
    }
}

#[test]
fn a_threat_to_the_mailbox_takes_a_threat_an_order_and_a_link() {
    let link = "<a href=\"https://example.net/go\">open</a>";
    let fires = |html: &str| ids(&judged(&html_mail(ANNA, "s", html))).contains(&"text.mailbox_threat");
    for said in [
        "Zimbra Webmail блокує доставку нових листів. Вирішіть цю проблему зараз.",
        "You have 7 pending messages. Click here to release messages to your inbox.",
        "Your mailbox is full. Take action to avoid losing mail.",
        "Your password expires today. Keep my password",
        "Ваш ящик переполнен, примите меры.",
    ] {
        assert!(fires(&format!("<p>{said}</p>{link}")), "{said}");
        assert!(fires(&format!("<p>{}</p>{link}", as_entities(said))), "{said}, as entities");
        assert!(!fires(&format!("<p>{said}</p>")), "{said}: with no link there is nothing to press");
    }
    for said in [
        // The order without the threat, and the threat without the order.
        "Click here to see the photos from Saturday.",
        "The server reported that your mailbox is full.",
        "See you at one. The place on 5th.",
    ] {
        assert!(!fires(&format!("<p>{said}</p>{link}")), "{said} is ordinary mail");
    }
}

#[test]
fn nobody_writes_your_address_into_the_subject() {
    let fires = |subject: &str| ids(&judged(&html_mail(ANNA, subject, "hello"))).contains(&"text.recipient_in_subject");
    assert!(fires("analyst@example.org  Action required"));
    assert!(fires("Notice for ANALYST@Example.org"));
    assert!(!fires("Action required"));
    assert!(!fires("Reply from anna@partner.example"));
}

#[test]
fn what_the_receiving_filter_found_is_passed_on() {
    let with = |header: &str| {
        let message = html_mail(ANNA, "s", "hello").replace("MIME-Version", &format!("{header}\r\nMIME-Version"));
        ids(&judged(&message)).contains(&"filter.blocklisted")
    };
    assert!(with("X-Spamd-Result: default: False [4.83 / 15.00];\tRBL_SPAMHAUS_CSS(2.00)[192.0.2.1:from]"));
    assert!(with("X-Spam-Status: Yes, score=7.1 tests=[RCVD_IN_XBL=0.4, HTML_MESSAGE=0.001]"));
    assert!(with("X-Spam-Status: No, score=2 tests=[URIBL_DBL_PHISH=2.5]"));
    for header in [
        // The lookup was refused: nothing was found, because nothing was asked.
        "X-Spam-Status: No, score=2.1 tests=[URIBL_BLOCKED=0.001, URIBL_DBL_BLOCKED_OPENDNS=0.001]",
        // A list of the trusted.
        "X-Spam-Status: No, score=-2 tests=[RCVD_IN_DNSWL_MED=-2.3, SPF_PASS=-0.001]",
        "X-Spamd-Result: default: False [0.10 / 15.00];\tMIME_HTML_ONLY(0.20)[];\tDMARC_POLICY_ALLOW(-0.50)[]",
        "X-Other: nothing",
    ] {
        assert!(!with(header), "{header}");
    }
}

/// A password reset from a service the reader uses: a link, the word
/// "password", the word "confirm". It is flagged for asking — it does ask —
/// and for nothing else here.
#[test]
fn an_ordinary_notice_trips_none_of_the_mailbox_rules() {
    let v = judged(&html_mail(
        "Example Shop <no-reply@shop.example>",
        "Your order has shipped",
        "<p>Hello, your order 1182 is on its way.</p><a href=\"https://shop.example/orders/1182\">Track it</a>",
    ));
    assert_eq!(v.score, 0, "{:?}", ids(&v));

    let reset = judged(&html_mail(
        "Example Shop <no-reply@shop.example>",
        "Reset your password",
        "<p>Confirm your account password change.</p><a href=\"https://shop.example/reset?t=1\">Reset</a>",
    ));
    assert_eq!(ids(&reset), vec!["text.credential_ask"]);
}
