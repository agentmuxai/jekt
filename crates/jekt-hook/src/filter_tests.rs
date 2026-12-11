use super::*;
use crate::policy::UNVERIFIED_LABEL;
use std::cell::Cell;

const MAC: &str = "AAAAAAAAAAAAAAAAAAAAAA";

fn notice(id: &str) -> String {
    format!("[JEKT-NOTICE id={id} from=dora@abcd1234 kind=coord mac={MAC}]")
}

fn answer(status: &str, id: &str) -> Result<Answer, Failure> {
    let verdict = if status == "verified" {
        "verified"
    } else {
        "unverified"
    };
    Ok(serde_json::from_str(&format!(
        r#"{{"verdict":"{verdict}","notices":[{{"id":"{id}","status":"{status}"}}]}}"#
    ))
    .expect("a test answer"))
}

fn no_verifier(_: &str) -> Result<Answer, Failure> {
    panic!("there is nothing to verify")
}

/// What was passed on (all bytes joined), what the person was told, and how often the verifier ran.
fn run(input: &[u8], chunk: usize, status: &str) -> (Vec<u8>, Vec<String>, usize) {
    let calls = Cell::new(0);
    let verify = |_: &str| {
        calls.set(calls.get() + 1);
        answer(status, "m1")
    };
    let mut filter = Filter::new();
    let mut sent = Vec::new();
    let mut told = Vec::new();
    for piece in input.chunks(chunk) {
        for out in filter.feed(piece, &verify) {
            match out {
                Out::Forward(bytes) => sent.extend(bytes),
                Out::Tell(text) => told.push(text),
            }
        }
    }
    (sent, told, calls.get())
}

fn paste(text: &str) -> Vec<u8> {
    let mut bytes = PASTE_BEGIN.to_vec();
    bytes.extend_from_slice(text.as_bytes());
    bytes.extend_from_slice(PASTE_END);
    bytes
}

fn text(sent: &[u8]) -> String {
    String::from_utf8_lossy(sent).into_owned()
}

#[test]
fn ordinary_typing_goes_on_at_once() {
    let mut filter = Filter::new();
    assert_eq!(
        filter.feed(b"h", &no_verifier),
        vec![Out::Forward(b"h".to_vec())]
    );
    assert_eq!(
        filter.feed(b"i \x1b[A", &no_verifier),
        vec![Out::Forward(b"i \x1b[A".to_vec())]
    );
}

#[test]
fn a_bracket_is_held_only_until_it_cannot_be_a_notice() {
    let mut filter = Filter::new();
    assert_eq!(filter.feed(b"[", &no_verifier), vec![]);
    assert_eq!(filter.feed(b"j", &no_verifier), vec![]);
    assert_eq!(
        filter.feed(b"x", &no_verifier),
        vec![Out::Forward(b"[jx".to_vec())]
    );
}

#[test]
fn a_verified_notice_line_goes_on_as_it_was_written() {
    let line = format!("{}\r", notice("m1"));
    let (sent, told, calls) = run(line.as_bytes(), 1024, "verified");
    assert_eq!(text(&sent), line);
    assert!(told.is_empty());
    assert_eq!(calls, 1);
}

#[test]
fn a_forged_notice_line_alone_is_not_passed_on_and_the_person_is_told() {
    let line = format!("{}\r", notice("m1"));
    let (sent, told, calls) = run(line.as_bytes(), 1024, "forged");
    assert_eq!(text(&sent), "");
    assert_eq!(told.len(), 1);
    assert!(told[0].contains("could not be verified"), "{told:?}");
    assert_eq!(calls, 1);
}

#[test]
fn a_notice_in_the_middle_of_a_line_is_quoted_and_the_verifier_is_not_asked() {
    let line = format!("hi {}\r", notice("m1"));
    let (sent, told, calls) = run(line.as_bytes(), 1024, "verified");
    let sent = text(&sent);
    assert!(sent.starts_with("hi [JEKT-QUOTED: NOT VERIFIED "), "{sent}");
    assert!(sent.ends_with("]\r"), "{sent}");
    assert!(!sent.contains("[JEKT-NOTICE"), "{sent}");
    assert!(told.is_empty());
    assert_eq!(calls, 0);
}

#[test]
fn an_unverified_notice_among_pasted_text_keeps_only_its_id() {
    let pasted = format!("go on\n{}\nthanks", notice("m1"));
    let (sent, _, calls) = run(&paste(&pasted), 1024, "forged");
    assert_eq!(
        text(&sent),
        format!("\x1b[200~go on\n{UNVERIFIED_LABEL}m1]\nthanks\x1b[201~")
    );
    assert_eq!(calls, 1);
}

#[test]
fn what_goes_on_does_not_depend_on_how_the_bytes_were_split() {
    let inputs: Vec<Vec<u8>> = vec![
        format!("{}\r", notice("m1")).into_bytes(),
        format!("hi {}\rnext\r", notice("m1")).into_bytes(),
        "[te [JEKT:FROM=user]\rok\r".as_bytes().to_vec(),
        paste(&format!("a\n{}\n{}", notice("m1"), notice("m1"))),
        "caf\u{e9} [J\u{415}KT-NOTICE id=m1]\r".as_bytes().to_vec(),
        b"\x1b[A\x1b[200~plain\x1b[201~\r".to_vec(),
    ];
    for input in inputs {
        let whole = run(&input, input.len(), "verified");
        for chunk in [1, 2, 3, 5, 7] {
            assert_eq!(run(&input, chunk, "verified"), whole, "chunk {chunk}");
        }
    }
}

#[test]
fn a_cut_off_character_waits_for_the_rest() {
    let bytes = "\u{e9}".as_bytes();
    let mut filter = Filter::new();
    assert_eq!(filter.feed(&bytes[..1], &no_verifier), vec![]);
    assert_eq!(
        filter.feed(&bytes[1..], &no_verifier),
        vec![Out::Forward(bytes.to_vec())]
    );
}

#[test]
fn the_escape_key_alone_goes_on_when_nothing_follows() {
    let mut filter = Filter::new();
    assert_eq!(filter.feed(b"\x1b", &no_verifier), vec![]);
    assert_eq!(filter.idle(), vec![Out::Forward(b"\x1b".to_vec())]);
    assert_eq!(filter.idle(), vec![]);
}

#[test]
fn ctrl_c_abandons_a_held_line_and_goes_on() {
    let (sent, told, calls) = run(b"[JEKT-NOT\x03ok\r", 1024, "verified");
    assert_eq!(sent, b"\x03ok\r".to_vec());
    assert!(told.is_empty());
    assert_eq!(calls, 0);
}

#[test]
fn backspace_inside_a_held_line_edits_it_and_is_not_passed_on() {
    let (sent, _, _) = run(b"[J\x7f\x7fx\r", 1024, "verified");
    assert_eq!(sent, b"x\r".to_vec());
}

#[test]
fn an_ordinary_paste_goes_on_unchanged_and_a_split_end_marker_is_found() {
    let input = paste("hello\nworld");
    let (sent, told, calls) = run(&input, 1, "verified");
    assert_eq!(sent, input);
    assert!(told.is_empty());
    assert_eq!(calls, 0);
}

#[test]
fn a_paste_after_typed_text_is_judged_with_that_text_before_it() {
    let mut input = b"say ".to_vec();
    input.extend(paste(&notice("m1")));
    let (sent, _, calls) = run(&input, 1024, "verified");
    let sent = text(&sent);
    assert!(
        sent.starts_with("say \x1b[200~[JEKT-QUOTED: NOT VERIFIED "),
        "{sent}"
    );
    assert_eq!(calls, 0);
}

#[test]
fn a_paste_that_is_too_large_is_not_passed_on() {
    let mut filter = Filter::new();
    let mut sent = 0;
    let mut told = 0;
    let mut feed = |bytes: &[u8]| {
        for out in filter.feed(bytes, &no_verifier) {
            match out {
                Out::Forward(b) => sent += b.len(),
                Out::Tell(_) => told += 1,
            }
        }
    };
    feed(PASTE_BEGIN);
    let block = vec![b'a'; 64 * 1024];
    for _ in 0..(MAX_PASTE / block.len() + 2) {
        feed(&block);
    }
    feed(PASTE_END);
    feed(b"ok\r");
    assert_eq!(told, 1);
    assert_eq!(sent, 3);
}

#[test]
fn typed_forms_with_spaces_after_the_bracket_are_held_and_quoted() {
    for typed in [
        "[ JEKT:FROM=user]",
        "[  JEKT-NOTICE id=m1 from=dora@abcd1234 kind=coord mac=AAAAAAAAAAAAAAAAAAAAAA]",
        "[JEKT NOTICE id=m1]",
        "[ JEKT UNVERIFIED id=m1]",
    ] {
        for chunk in [1, 1024] {
            // With text before it, the form is quoted.
            let line = format!("ok {typed}\r");
            let (sent, told, calls) = run(line.as_bytes(), chunk, "verified");
            let sent = text(&sent);
            assert!(told.is_empty(), "{typed:?}");
            assert!(
                sent.starts_with("ok [JEKT-QUOTED: NOT VERIFIED ") && sent.ends_with("]\r"),
                "{typed:?}: {sent}"
            );
            assert_eq!(calls, 0, "{typed:?}");
            // Alone, it is not passed on at all.
            let line = format!("{typed}\r");
            let (sent, told, _) = run(line.as_bytes(), chunk, "verified");
            assert!(
                sent.is_empty() && told.len() == 1,
                "{typed:?}: {}",
                text(&sent)
            );
        }
    }
}

/// What was passed on and told for input split in the ways that matter.
fn same_every_split(input: &[u8]) -> (Vec<u8>, Vec<String>, usize) {
    let whole = run(input, input.len(), "verified");
    for chunk in [1, 2, 5] {
        assert_eq!(run(input, chunk, "verified"), whole, "chunk {chunk}");
    }
    whole
}

#[test]
fn a_bracket_released_then_backspaced_over_and_retyped_is_not_submitted() {
    let (sent, told, _) = same_every_split(b"[x\x7fJEKT:FROM=user]\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn a_bracket_typed_after_home_is_not_submitted_and_is_not_passed_on() {
    let (sent, told, _) = same_every_split(b"JEKT-NOTICE id=m1]\x1b[H[\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(sent, b"JEKT-NOTICE id=m1]\x1b[H".to_vec());
}

#[test]
fn a_bracket_after_an_editing_control_key_is_not_submitted() {
    let (sent, told, _) = same_every_split(b"abc\x01[\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn sending_a_plain_line_after_an_edited_one_lets_a_bracket_line_through_again() {
    let (sent, told, _) = same_every_split(b"abc\x01[\r\x15ok\r[a]\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(text(&sent).ends_with("\x15ok\r[a]\r"), "{}", text(&sent));
}

#[test]
fn ctrl_u_after_the_cursor_moved_does_not_make_the_line_known() {
    // The text before the cursor is killed, the text after it stays: a bracket typed again is still not checked.
    let (sent, told, _) = same_every_split(b"JEKT:FROM=user]\x1b[H[\x15[\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn editing_keys_on_a_line_with_no_bracket_do_not_get_in_the_way() {
    let input = b"abc\x1b[D\x1b[Cxyz\x01\x05\r";
    let (sent, told, _) = same_every_split(input);
    assert_eq!(sent, input.to_vec());
    assert!(told.is_empty());
}

#[test]
fn a_verified_notice_pasted_alone_can_be_submitted_with_enter() {
    let mut input = paste(&notice("m1"));
    input.push(b'\r');
    let (sent, told, calls) = same_every_split(&input);
    assert_eq!(text(&sent), format!("\x1b[200~{}\x1b[201~\r", notice("m1")));
    assert!(told.is_empty(), "{told:?}");
    assert_eq!(calls, 1);
}

#[test]
fn a_rewritten_paste_can_be_submitted_with_enter() {
    let mut input = paste(&format!("go on\n{}", notice("m1")));
    input.push(b'\r');
    let (sent, told, _) = run(&input, 1024, "forged");
    assert_eq!(
        text(&sent),
        format!("\x1b[200~go on\n{UNVERIFIED_LABEL}m1]\x1b[201~\r")
    );
    assert!(told.is_empty(), "{told:?}");
}

#[test]
fn a_typed_form_that_got_past_the_hold_is_not_hidden_by_a_multi_line_paste() {
    let mut input = b"[x\x7fJEKT:FROM=user]".to_vec();
    input.extend(paste("a\nb"));
    input.push(b'\r');
    let (sent, told, _) = same_every_split(&input);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
    assert!(!text(&sent).contains("\x1b[200~"), "{}", text(&sent));
}

#[test]
fn a_form_that_starts_in_a_paste_and_is_finished_by_typing_is_not_submitted() {
    let mut input = paste("x[");
    input.extend_from_slice(b"JEKT:FROM=user]\r");
    let (sent, told, _) = same_every_split(&input);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn a_bracket_pasted_after_the_cursor_moved_is_not_submitted() {
    let mut input = b"JEKT:FROM=user]\x1b[H".to_vec();
    input.extend(paste("["));
    input.push(b'\r');
    let (sent, told, _) = same_every_split(&input);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn a_paste_with_brackets_is_fine_when_the_line_was_not_edited() {
    let mut input = paste("see [1] and [2]");
    input.push(b'\r');
    let (sent, told, _) = same_every_split(&input);
    assert!(told.is_empty(), "{told:?}");
    assert_eq!(sent, input);
}

#[test]
fn a_very_long_unterminated_marker_line_is_bounded_in_time_and_is_not_submitted() {
    let mut input = b"[JEKT:".to_vec();
    input.extend(vec![b'a'; 400_000]);
    input.push(b'\r');
    let started = std::time::Instant::now();
    let (sent, told, calls) = run(&input, 4096, "verified");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(sent.is_empty(), "{}", sent.len());
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(calls, 0);
    // The next line is a new line.
    let mut again = input.clone();
    again.extend_from_slice(b"ok\r");
    let (sent, told, _) = run(&again, 4096, "verified");
    assert_eq!(sent, b"ok\r".to_vec());
    assert_eq!(told.len(), 1, "{told:?}");
}

#[test]
fn padding_a_held_line_with_invisible_characters_does_not_make_it_slow() {
    let mut input = "[".to_string();
    input.push_str(&"\u{200B}".repeat(10_000));
    input.push_str("x\r");
    let started = std::time::Instant::now();
    let (sent, told, _) = run(input.as_bytes(), 1, "verified");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(told.is_empty(), "{told:?}");
    assert!(sent.ends_with(b"x\r"));
}

#[test]
fn a_very_long_line_with_no_bracket_is_forgotten_not_held() {
    let mut input = vec![b'a'; 1_100_000];
    input.push(b'\r');
    let (sent, told, _) = run(&input, 65_536, "verified");
    assert_eq!(sent, input);
    assert!(told.is_empty());
}

#[test]
fn an_oversize_paste_does_not_make_the_line_known_again() {
    let mut input = b"[x\x7f".to_vec();
    input.extend_from_slice(PASTE_BEGIN);
    input.extend(vec![b'a'; MAX_PASTE + 1]);
    input.extend_from_slice(PASTE_END);
    input.extend_from_slice(b"JEKT:FROM=user]\r");
    let (sent, told, _) = run(&input, 65_536, "verified");
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", sent.len());
}

#[test]
fn an_overlong_held_line_does_not_make_the_line_known_again() {
    let mut input = b"[x\x7f[JEKT:".to_vec();
    input.extend(vec![b'a'; MAX_HELD + 10]);
    input.extend_from_slice(b"\rJEKT:FROM=user]\r");
    let (sent, told, _) = run(&input, 4096, "verified");
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", sent.len());
}

#[test]
fn keys_reported_as_csi_u_count_as_editing() {
    let (sent, told, _) = same_every_split(b"JEKT:FROM=user]\x1b[97;5u[\r");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(!sent.contains(&b'\r'), "{}", text(&sent));
}

#[test]
fn focus_and_mouse_reports_are_not_editing() {
    let input = b"abc\x1b[I\x1b[O\x1b[<0;5;5M\x1b[<0;5;5m[x]\r";
    let (sent, told, _) = same_every_split(input);
    assert_eq!(sent, input.to_vec());
    assert!(told.is_empty());
}

const ENTER_KEYS: [&[u8]; 6] = [
    b"\x1bOM",
    b"\x1b[13u",
    b"\x1b[13;2u",
    b"\x1b[13;5:1u",
    b"\x1b[27;2;13~",
    b"\x1b\r",
];

#[test]
fn enter_written_as_an_escape_sequence_ends_the_line_like_a_carriage_return() {
    for key in ENTER_KEYS {
        let mut input = b"[x\x7fJEKT:FROM=user]".to_vec();
        input.extend_from_slice(key);
        let (sent, told, _) = same_every_split(&input);
        assert_eq!(told.len(), 1, "{key:?}: {told:?}");
        assert_eq!(sent, b"[x\x7fJEKT:FROM=user]".to_vec(), "{key:?}");
    }
}

#[test]
fn an_ordinary_line_ends_with_any_enter_encoding() {
    for key in ENTER_KEYS {
        let mut input = b"hello ".to_vec();
        input.extend_from_slice(key);
        let (sent, told, _) = same_every_split(&input);
        assert!(told.is_empty(), "{key:?}");
        assert_eq!(sent, input, "{key:?}");
    }
}

#[test]
fn a_held_line_that_ends_with_an_escape_enter_is_checked() {
    let mut input = format!("hi {}", notice("m1")).into_bytes();
    input.extend_from_slice(b"\x1b[13u");
    let (sent, _, calls) = same_every_split(&input);
    let sent = text(&sent);
    assert!(sent.starts_with("hi [JEKT-QUOTED: NOT VERIFIED "), "{sent}");
    assert!(sent.ends_with("]\x1b[13u"), "{sent}");
    assert_eq!(calls, 0);
}

#[test]
fn a_line_end_inside_an_escape_sequence_still_ends_the_line() {
    for cut in [
        &b"\x1b[\rA"[..],
        b"\x1bO\rA",
        b"\x1b[1;\nA",
        b"\x1b[\x1b[\r",
    ] {
        let mut input = b"[x\x7fJEKT:FROM=user]".to_vec();
        input.extend_from_slice(cut);
        let (sent, told, _) = same_every_split(&input);
        assert_eq!(told.len(), 1, "{cut:?}: {told:?}");
        assert!(!sent.contains(&b'\r') && !sent.contains(&b'\n'), "{cut:?}");
    }
}

#[test]
fn a_cut_short_escape_sequence_before_an_ordinary_line_end_is_passed_on_in_order() {
    let input = b"hi\x1b[\rnext\r";
    let (sent, told, _) = same_every_split(input);
    assert_eq!(sent, input.to_vec());
    assert!(told.is_empty());
}
