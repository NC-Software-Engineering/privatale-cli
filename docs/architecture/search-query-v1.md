# Journal search query v1

The unlocked CLI reads UTF-8 from standard input. For example, the following
query finds entries whose dates overlap 2026, whose tag is named or aliased
to “Лятна почивка”, and whose text contains the phrase “на море” and a word
starting with “плаж”, excluding entries mentioning “дъжд”.

```sh
printf '%s\n' 'tag:"Лятна почивка" date:2026 "на море" плаж* -дъжд' | privatale --json search --query
```

| Input | Meaning |
| --- | --- |
| `one two` | Both tokens occur anywhere in the Markdown body. |
| `"one two"` | Adjacent tokens occur in this order. A doubled quote inside quotes represents one literal quote. |
| `word*` | A token starts with this prefix. An unquoted text term may have one trailing asterisk. |
| `-word`, `-"a phrase"`, `-word*` | Exclude matching entries. A query may contain only exclusions. |
| `tag:Trip`, `-tag:"Family trip"` | Require or exclude the resolved tag. Quote names containing whitespace. Names and aliases follow the tag catalogue's case-sensitive normalization. |
| `date:2026`, `date:2026-07`, `date:2026-07-14`, `date:2000/2010` | The entry's date interval overlaps the query interval, inclusive of both endpoints. |
| `date:none` | Search undated entries. All other queries search dated entries. |

Whitespace separates conditions. Every condition must hold. Quoted phrases
and individual words go through the journal's FTS5 tokenizer. Inputs such as
`OR` and `NEAR` match words, and punctuation such as `^` and `:` has no
operator meaning. A punctuation-only positive term matches no entry.
Quote text that resembles a filter, for example `"field:value"`.

The maximum query size is 1024 UTF-8 bytes after removing one final line
ending. Syntax errors exit with status 2 and report `E_QUERY`, the error
kind and a zero-based byte offset. Examples include an unknown or empty
filter, an unclosed quote, an invalid date and an internal wildcard.

Results contain up to 100 matching entry IDs ordered by ID. JSON output uses
`{"ids":[...]}`. Trashed entries and entries marked `encryptedOnly` are
excluded from every query. Without `--query`, standard input is a single
literal phrase.
