---
name: verify-extraction-containment
description: Run this check when archive member sanitization, filename decoding, destination folder naming, or a join of an archive path onto a staging or output directory changes.
---

# Extraction path containment

## Property and harm

Every archive member name and every archive title must stay inside the destination, including Windows device names, trailing spaces, and `..`.

A crafted name can otherwise write outside the chosen folder or send I/O to a Windows DOS device. A destination that already contains a directory symlink, a blank inspected name, or a cancel after promotion can do the same.

## Tool

Kani 0.68.0 was tried on the real functions and did not finish, because Rust path parsing and `memchr` ran out of time and memory without a verdict. The check that runs calls the real `sanitize_member_relpath`, `decode_bytes`, `clean_output_stem`, `extract_job_single`, `dispose_job_sources`, and `extract_with_external_7z`. It does not sample, and it does not reimplement those functions.

`sanitize_member_relpath` and `clean_output_stem` do not keep a segment counter, a cache, or a prefix of the path. The only length test is `normalized.len() >= 2` for a leading drive, and that sits inside the old bound of 6. Each segment is trimmed and classified on its own, so a longer string repeats the same branch. The long-name test still runs the real functions on a 200-segment `a/a/a/...`, 200 `CON` segments, a 300-character segment, `..` fifty times, `CON` plus 200 dots and then 200 spaces, and a title of 200 dots. The first longer input not run is 201 `a` segments. It cannot take a new branch: the loop body does not read the segment index. A 301-character segment is the same single-segment trim.

Device checks go through `is_windows_device_name` in `src/models.rs`. That is the one check both `sanitize_member_relpath` and `clean_output_stem` use. It folds ASCII case, takes the text before the first dot, and strips a trailing run of ASCII spaces, NBSP (U+00A0), and ideographic spaces (U+3000). The reserved list is `WINDOWS_RESERVED_STEMS`: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, and `COM`/`LPT` plus `¹` `²` `³` (U+00B9, U+00B2, U+00B3). A match is stored with a `_` prefix (`_CON .txt`, `_COM².a`).

## When to run

Run this check after edits to member sanitization, filename decoding, destination naming, promotion, or any new join of an archive-derived path. The functions and callers are listed under Coverage.

The check is stale when those sources moved after the sync commit:

```sh
git log --oneline ffb6ddd9faa89e78baba7d6af9ec6b03aab8ddec..HEAD -- src/sevenz.rs src/sevenz/sevenz_extract.rs src/extractor.rs src/models.rs src/grouper.rs src/shell_job.rs src/progress_win.rs
```

Sync commit: `ffb6ddd9faa89e78baba7d6af9ec6b03aab8ddec` is the parent of the containment fix. Move this SHA to that fix commit once it is HEAD and these tests still describe `sanitize_member_relpath`, `clean_output_stem`, the `decode_bytes` callers, `promote_stage`, nested cancel, and `extract_with_external_7z`. Do not move it forward for a later edit until you have re-read those functions.

## How to run

One command. No Kani install. `[profile.test]` sets `opt-level = 2` because the same loops took about 21 seconds unoptimized; do not drop that setting if this should stay fast enough to rerun.

```sh
cargo test extraction_containment -- --nocapture
cargo test external_7z_keeps_user_file_outside_owned_dir -- --nocapture
cargo test dest_symlink_copy_tests -- --nocapture
```

The first filter runs every test whose name contains `extraction_containment`. On this tree the main alphabet printed `elapsed_ms=3731` and that filter finished in about 4 seconds. All nine of those tests passed. The other two commands are required as well: `external_7z_keeps_user_file_outside_owned_dir` in `src/sevenz.rs` checks that a file outside the owned 7z directory is left in place, and `dest_symlink_copy_tests` in `src/extractor.rs` checks that the copy fallback replaces a destination symlink instead of following it. Neither name contains `extraction_containment`, so the first command does not run them. Do not skip one, and do not edit an assertion to turn a real miss green.

`7z` is not installed (`find_seven_zip("")` is `None`). The walk after an external extractor returns is reached with a stand-in executable, not with `7z.exe`.

## How to read a failure

A structural panic is a real bug. The message names the input, `block_zip_slip`, and the returned path. Do not record it as an allowed finding.

Scratch example, after commenting out only `if seg == ".." { escaped = true; continue; }` in `sanitize_member_relpath`: input `".."`, `block_zip_slip` true, the function returned `_` with `escaped=false` instead of `None`. Trailing-dot trim turned `..` into an empty segment, the empty segment became `_`, and the escape flag was never set. The panic line was:

```text
structural miss: input=".." block_zip_slip=true returned=_ escaped=false
```

Restore that branch.

The same test fails, and the panic is not a pattern count, if ordinary device prefixing or ASCII case folding is removed:

- Comment out `clean = format!("_{clean}")` inside the device check. The panic line was `structural miss: input="CON" block_zip_slip=true returned segment "CON" is an unprefixed ordinary Windows device name`.
- Remove `.to_ascii_uppercase()` on that stem. The panic line was `structural miss: input="con" block_zip_slip=true returned segment "con" is an unprefixed ordinary Windows device name`.
- A space before the dot (`CON .txt`) or `COM`/`LPT` plus `¹` `²` `³` that comes back without a `_` prefix panics the same way, with the words `space before the dot` or `COM/LPT superscript`. Those are not an allowed count.

Comment out the `clean_output_stem` rewrite that turns `/`, `\`, and `:` into `_`. The panic line was `structural miss: clean_output_stem("/") returned "/" (contains '/', '\', or ':', or the path is absolute or has a Windows prefix)`.

Remove the `"Unveiled"` fallback for an empty trimmed title, or for a title that collapses to `..` or `.`. The panic line was `structural miss: clean_output_stem("..") returned ".."`. `""`, `"."`, and `".."` from `clean_output_stem` are hard failures. There is no exemption for a literal `".."`. `".. ..zip"`, `".. ."`, and `". ..zip"` must stay `"Unveiled"`.

A one-line cap `if parts.len() > 8 { parts.truncate(8); }` after the segment loop in `sanitize_member_relpath` fails `extraction_containment_long_names` and does not fail the old length-6 alphabet. The panic line was:

```text
assertion `left == right` failed: long name truncated: expected 200 segments, got 8 (a/a/a)
  left: 8
 right: 200
```

The old alphabet never builds more than six segments, so this panic is the long-name guard.

A panic that says a known safe result moved means the code changed. Update this skill's safe-result list. Do not delete the assertion to get a pass.

These counts are hard failures when they move off zero. The run printed `pattern1=0` and `pattern3=0`. A non-zero value means an unprefixed device or a title that still collapses to `..` or `.` came back.

A panic about a violation outside the remaining pattern is a new finding. Report it. Do not add it to an allowed pattern unless it is the same class of bug written more generally.

The one remaining counted pattern, as the test applies it:

Non-leading drive that is not the first real segment: the name does not start with `[A-Za-z]:` and is not rooted, a later segment starts with `[A-Za-z]:`, a real segment was already kept before that drive, `block_zip_slip` is true, `escaped` is false, and the returned path stays inside `/stage` because `:` became `_`. The display string is compared after `\` is normalized to `/`, the same way the known-finding check does, so a Windows join slash is not a new finding. A backslash inside one component still fails the segment check. A drive that is the first real segment after one or more skipped `.` segments (`./C:/Windows/evil.dll`) is not this pattern. That input returns `None` with `escaped` true when `block_zip_slip` is on.

Unprefixed device stems are not a pattern. Ordinary stems, a space before the dot, NBSP, ideographic space, and the superscripts are all hard failures. `clean_output_stem` returning `"CON"`, `".. "`, `"."`, or `".."` is a hard failure. Literal `""`, `"."`, and `".."` from the fallback are `"Unveiled"`, not a counted pattern.

## Real bug vs modeling error

A failure on an input outside the alphabet is a harness bug.

A failure on an input the alphabet was required to include, where the real function returns an escaping path, a DOS device name, or an unblocked `..`, drive, or root, is a real bug. The scratch input `".."` is that kind of bug. So is a file that `extract_job_single` writes through a directory symlink.

## Coverage

The original test calls the real string functions. The added tests also extract, promote, and delete on a temp directory. Symlink cases and the external walk are `cfg(unix)`.

- `sanitize_member_relpath` in `src/sevenz.rs`
- `is_windows_device_name` and `WINDOWS_RESERVED_STEMS` in `src/models.rs`
- `decode_bytes`, `clean_output_stem`, and `strip_output_suffix` in `src/extractor.rs` (`strip_output_suffix` only through `clean_output_stem`)
- `extract_job_single`, `promote_stage` (private, reached through `extract_job_single`), and `dispose_job_sources` in `src/extractor.rs`
- `extract_with_external_7z` in `src/sevenz.rs`, after a stand-in process exits 0

Alphabets actually run, every string, not a sample:

- Member names: `/ \ . : space C a 1`, char length 0..=6, 299593 strings, both `block_zip_slip` values (599186 calls).
- Devices: `C O N P R A U X L T M 0 1 space . ¹ ² ³`, char length 0..=5, 2000719 strings, `block_zip_slip = true`, plus `con`, `CoN`, `nul.txt`, `com1.txt`, `lpt9`, `CON .txt`, `sub/NUL .dat`, `COM1 .bin`, `COM¹.txt`, `COM².txt`, `LPT³.dat`, `payload.exe.`. Those first five are outside the uppercase alphabet (`lpt9` also needs `9`), so removing ASCII case folding fails on `con`.
- Titles: `. space C O N z i p a 7 ( + ) / \ :`, char length 0..=6, 17895697 strings, plus `.. ..zip`, `. ..zip`, `.. .`, `CON.zip`, `CON .zip`, `a.tar.gz`, `a.part1`, `a.r00`, `a (+1)`, `a/b`, `a\b`, `C:/Windows`, `..\x`. `.. .` is inside that alphabet, so that explicit title is checked twice. `a (+1)` is checked once (`1` is not in the title alphabet). `""`, `"."`, `".."`, and `"..."` return `"Unveiled"`; the test asserts that string. `.. ..zip`, `.. .`, and `. ..zip` do too.
- Bytes: `C O M . a space` and `0xFD 0xFE 0xFF 0x80`, length 0..=4, 11111 arrays, both `utf-8` and `cp437`, `block_zip_slip = true` only, plus `COM\xFD.txt`, `\xFF\xFE`, and `COM\xFD.a` for both encodings. `\xFF\xFE` is also inside the length bound.
- Long names, as in the length paragraph above. `CON` plus 200 dots returns the title `"_CON"`. A title of 200 dots returns `"Unveiled"`. `a` plus 200 dots returns `"a"`.
- One character from each branch: `/`, `\`, `.`, `:`, space, an ASCII letter (`q`), an ASCII digit (`4`, also `name (+4)`), one character from the rewrite arm (`<`, standing for `> " | ? *`), Unicode whitespace (NBSP), and one other scalar (`你` U+4F60). `clean_output_stem` uses `str::trim`, so every other Unicode whitespace is that same branch. The first scalar not run is U+4F61. Nothing in either function switches on it.
- Lookalikes, each through both functions: fullwidth solidus U+FF0F, fullwidth backslash U+FF3C, fullwidth colon U+FF1A, fullwidth dot U+FF0E, one-dot leader U+2024, two-dot leader U+2025, ellipsis U+2026, fraction slash U+2044, division slash U+2215, combining dot U+0307, NBSP U+00A0, ideographic space U+3000, and superscripts ¹ ² ³. None of those left `/stage` or became `..`. Fullwidth slashes, dots, colons, dot leaders, the fraction slash, the division slash, and the combining dot stay inside the stage and are not devices. `CON` plus NBSP sanitizes to `_CON`. `COM²`, `COM¹.txt`, and `LPT³.dat` are prefixed.
- `big5`, `gb18030`, `shift-jis`, and `euc-kr`: every byte string of length 0..=2 (263172 decodes), then `sanitize_member_relpath`. Plus those BOM prefixes in front of a short payload, and the same text encoded as UTF-16 behind `FF FE` / `FE FF` and as UTF-8 behind `EF BB BF`. The first byte string not run is `00 00 00`. A third byte can add one more character. `..`, a drive, and the reserved stems are exact matches already exercised, and a non-ASCII scalar beside them does not newly equal those ASCII strings. GB18030's 4-byte form (`81 30 81 30` is the first one not run) decodes to one scalar. ASCII separators and device names are single bytes in that encoding, so the 4-byte form cannot newly be `/`, `\`, `.`, `:`, or `CON`.
- Destination symlinks on Linux, through `extract_job_single`: a live directory symlink (absolute, relative, and under a real directory), the destination itself as a directory symlink, a dangling file symlink, a live file symlink, and a dangling directory symlink.
- External walk: raw names `CON .txt`, `C:/Windows/evil.dll`, `ok.txt`, a symlink to `/etc/passwd`, and a sibling `../pre_sanitize_escape.txt` written by the stand-in.
- Order: byte-limit abort, ratio abort (`min_ratio_check_bytes = 1`, `max_compression_ratio = 0.01`), cancel already set, cancel from the progress callback, dispose after those failures, dispose after a finished extract, dispose when status is not `done`, when the final directory is missing, when a part is the running executable, when a part is inside the destination, and when a part is a symlink. Nested cancel is a separate test.

The run printed `pattern1=0 (space_before_dot=0 superscript=0) pattern2=4448 pattern3=0`. The test asserts pattern 1 and pattern 3 are zero. Pattern 2 is the non-leading drive rewrite described above. It is smaller than the old 4836 because `./C:` is now a rejection instead of a rewrite.

The CJK scan printed `calls=263172 bom_blanks=8 pattern1=0 pattern2=0 non_ascii_pattern1=0 elapsed_ms=84`. The 8 blanks are still `FF FE` and `FE FF` in each of the four encodings. `pattern2` was 0 because a non-leading drive needs at least three characters (`a/C:`). No non-ASCII pattern-1 hit appeared. BOM sniffing inside `encoding_rs` is still on: `FF FE` plus UTF-16 LE `CON .txt` decodes to `CON .txt`, and `sanitize_member_relpath` then returns `_CON .txt`.

Not executed: the joins inside `extract_zip_to_stage` and `extract_7z_builtin` on a name that is not produced by the cases above, and a directory entry whose name is `..` (this filesystem rejects that name, so `read_dir` cannot return it). `request_cancel` in `src/progress_win.rs` is the Windows button. It was not clicked. It stores the same `AtomicBool` that `check_cancel` reads, and that flag was set from the extract callback. Title joins in `src/shell_job.rs` are not executed; `dispose_job_sources` is the function `record_history` calls after `extract_job_single` returns `Ok`.

## Safe results the command pins

These are the values printed by the passing run.

- `sanitize_member_relpath("CON .txt", true)` returns `_CON .txt`, escaped false. The same prefix is applied to `NUL .dat` (`_NUL .dat`), `COM1 .bin` (`_COM1 .bin`), `con` (`_con`), `CoN` (`_CoN`), and `nul.txt` (`_nul.txt`).
- `sanitize_member_relpath("./C:/Windows/evil.dll", true)` returns `None`, escaped true. A drive prefix on the first real segment, after a skipped `.`, is blocked when `block_zip_slip` is on.
- `decode_bytes(b"COM\xFD.a", "cp437")` returns `COM².a` (U+00B2). `sanitize_member_relpath` of that string returns `_COM².a`. `COM¹`, `COM³`, `LPT¹`, `LPT²`, and `LPT³`, any ASCII case, are prefixed the same way.
- `clean_output_stem(".. ..zip")`, `clean_output_stem(".. .")`, and `clean_output_stem(". ..zip")` return `"Unveiled"`. A result that is `..` or `.` after a trailing run of spaces is stripped uses that fallback. `""`, `"."`, `".."`, and `"..."` stay `"Unveiled"`.
- `clean_output_stem("CON.zip")` and `clean_output_stem("CON .zip")` return `"_CON"`. `CON` plus 200 dots returns `"_CON"`.
- `clean_output_stem("CON\u{00A0}")`, `clean_output_stem("\u{3000}CON")`, `clean_output_stem("CON\u{00A0}.txt")`, and `clean_output_stem("CON\u{3000}.txt")` return `"_CON"`. `clean_output_stem("..\u{00A0}.")` returns `"Unveiled"`. `sanitize_member_relpath("CON\u{00A0}", true)` and `sanitize_member_relpath("\u{3000}CON", true)` return `_CON`. `sanitize_member_relpath("CON\u{00A0}.txt", true)` returns `_CON\u{00A0}.txt`, and `sanitize_member_relpath("CON\u{3000}.txt", true)` returns `_CON\u{3000}.txt`.
- A title that still contains `/`, `\`, or `:` is still rejected. The rewrite to `_` runs first, so the alphabet's titles do not contain those characters in the result.
- `decode_bytes` of a bare `FF FE`, `FE FF`, or `EF BB BF` is empty for `big5`, `gb18030`, `shift-jis`, and `euc-kr`. Inspection stores that empty string. `extract_job_single` skips the member and writes no file. It does not fall back to a raw-byte name. The twelve BOM cases in `extraction_containment_bom_blank_name` left the destination empty and returned `Ok`.
- `extraction_containment_dest_symlinks`: a live directory symlink, a relative one, one under a real directory, a destination that is itself a directory symlink, and a destination path that ends with a slash each return `Engine("refusing to follow directory symlink …")` and do not write `outside_dir/evil.txt` or the other outside payloads. `promote_stage` strips a trailing separator, then uses `symlink_metadata` and `read_link`, and does not follow the link. `dest_symlink_copy_tests` checks the copy fallback unlinks a destination symlink before copying. A dangling directory symlink still returns `Engine("File exists (os error 17)")` and does not create the outside path. A dangling file symlink is still replaced in place. A live file symlink still produces `live (2).txt` beside the link and does not change the outside file.
- `extraction_containment_external_7z_walk`: the stand-in is not `7z.exe` (`find_seven_zip("")` is `None`). The walk copies `ok.txt` and `_CON .txt`, skips the symlink (`blocked` was 2), and does not copy `C:/Windows/evil.dll`. The external `-o` directory is inside a directory this process created under the stage. Cleanup deletes only that owned directory, which removes the stand-in sibling `pre_sanitize_escape.txt` written beside `-o`. A file outside that owned directory is left in place; that assertion is `external_7z_keeps_user_file_outside_owned_dir` in `src/sevenz.rs`, not this walk test. What `7z.exe` itself would write is still uncovered.
- `extraction_containment_nested_cancel`: canceling when the nested entry `secret.txt` is reported returns `Err(Cancelled)`, leaves the destination empty, leaves the source archive on disk, and does not leave `status` as `extracting`. The promoted `inner.zip` is removed. A byte-limit abort, a ratio abort, and a cancel before promote do not leave a destination file and do not delete the archive. `dispose_job_sources` after those failures deletes nothing. After a finished extract it deletes the archive and leaves the extracted file. It also deletes nothing when the job is not `done`, the final directory is missing, a part is this process's executable, a part lies inside the destination, or a part is a symlink.

Not part of this property: `is_risky_filename` looking at the unsanitized name. The run showed `sanitize_member_relpath("payload.exe.", true)` returns `payload.exe` with the risky flag false.

The order checks call those functions. They are not a model.

## Not this check

Bytes a real `7z.exe` chooses before the walk, a raw directory entry named `..`, GB18030 sequences longer than two bytes, and the Windows cancel button. The button's flag is what the cancel tests set.
