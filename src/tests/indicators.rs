//! What is pulled out of the body: addresses to pivot on, and the pressure
//! the message applies.

#[test]
fn every_kind_of_indicator_is_labelled() {
    let text = "call 10.0.0.7 or visit http://evil.test/pay now, mail us at \
                collector@evil.test, pay to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
    let found = crate::ioc::extract(text);
    assert!(found.contains(&"IP: 10.0.0.7".to_string()), "{found:?}");
    assert!(found.contains(&"URL: http://evil.test/pay".to_string()), "{found:?}");
    assert!(found.contains(&"Email: collector@evil.test".to_string()), "{found:?}");
    assert!(
        found.iter().any(|i| i.starts_with("BTC: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")),
        "{found:?}"
    );
}

/// The same address twice is one indicator. An analyst pivots on each once.
#[test]
fn repeats_collapse_and_the_list_is_ordered() {
    let found = crate::ioc::extract("10.0.0.7 and 10.0.0.7 and 10.0.0.7");
    assert_eq!(found, vec!["IP: 10.0.0.7".to_string()]);

    let mut sorted = crate::ioc::extract("zz@b.com http://a.test 10.0.0.7");
    let expected = sorted.clone();
    sorted.sort();
    assert_eq!(sorted, expected, "extract must return them sorted");
}

#[test]
fn ordinary_prose_yields_nothing() {
    assert!(crate::ioc::extract("See you at one. The place on 5th.").is_empty());
}
