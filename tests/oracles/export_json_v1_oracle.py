# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
"""Validate the public journal JSON format without calling the product codec."""
import calendar
from datetime import date
import json
from pathlib import Path
import re
import sys
import unicodedata


ROOT = Path(__file__).resolve().parents[2] / "test-vectors/export-json-v1"
ID = re.compile("[0-9a-f]{32}")
MODULES = {"journal", "tags", "contacts", "finance", "test-record", "test-record-2", "test-record-3"}
NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?")
NUMERIC_TOKEN = re.compile(
    r"[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|(?i:\.(?:inf|nan))|"
    r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)"
)


class Invalid(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(condition, code="value"):
    if not condition:
        raise Invalid(code)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "field")
        result[key] = value
    return result


def members(obj, required, optional=""):
    require(type(obj) is dict)
    expected = set(required.split())
    require(expected <= obj.keys() <= expected.union(optional.split()), "field")


def u64(n, minimum=0):
    require(type(n) is int and minimum <= n < 2**64)


def identifier(value):
    require(isinstance(value, str) and ID.fullmatch(value) and value != "0"*32, "id")


def reference(value, module=None):
    require(isinstance(value, str), "id")
    parts = value.split("/")
    require(len(parts) == 2 and parts[0] in MODULES and module in (None, parts[0]), "id")
    identifier(parts[1])


def metadata_reference(uri):
    require(uri.startswith("privatale:"))
    try:
        reference(uri[len("privatale:"):])
    except Invalid as exc:
        raise Invalid("value") from exc


def array(value):
    require(type(value) is list)
    return value


def string(value):
    require(type(value) is str)
    return value


def controls(value):
    return any(unicodedata.category(c) == "Cc" for c in value)


def key_name(key):
    require(key and len(key.encode()) <= 64 and "/" not in key and not controls(key))


def date_bounds(text):
    require(re.fullmatch(r"[0-9]{4}(?:-[0-9]{2}(?:-[0-9]{2})?)?", text))
    parts = [int(x) for x in text.split("-")]
    year = parts[0]
    month = parts[1] if len(parts) >= 2 else 1
    try:
        if len(parts) == 3:
            day = date(*parts)
            return day, day
        end_month = 12 if len(parts) == 1 else month
        return date(year, month, 1), date(year, end_month, calendar.monthrange(year, end_month)[1])
    except ValueError as exc:
        raise Invalid("value") from exc


def journal_date(text):
    parts = string(text).split("/")
    require(len(parts) in (1, 2))
    start = date_bounds(parts[0])[0]
    require(start <= date_bounds(parts[-1])[1])


def decimal(text):
    return NUMBER.fullmatch(text) and text != "-0"


def flow_quote(value):
    # The storage grammar uses short escapes only for newline, CR and tab.
    escaped = {'"': r'\"', '\\': r'\\', '\n': r'\n', '\r': r'\r', '\t': r'\t'}
    return '"' + ''.join(escaped.get(c, f"\\u{ord(c):04x}" if controls(c) else c) for c in value) + '"'


def yaml_flow(text):
    """Recognize the canonical *storage* notation. File-level YAML is not involved."""
    decoder = json.JSONDecoder()

    def quoted(pos):
        require(pos < len(text) and text[pos] == '"')
        try:
            value, end = decoder.raw_decode(text, pos)
        except ValueError as exc:
            raise Invalid("value") from exc
        require(flow_quote(value) == text[pos:end])
        return value, end

    def node(pos, depth):
        require(depth <= 32 and pos < len(text))
        ch = text[pos]
        if ch == '"':
            return quoted(pos)[1], "string"
        if ch in "[{":
            end_ch = "]" if ch == "[" else "}"
            pos += 1
            prev = None
            if text.startswith(end_ch, pos):
                return pos+1, "yaml"
            while True:
                if ch == "{":
                    key, pos = quoted(pos)
                    key_name(key)
                    require(prev is None or prev < key)
                    prev = key
                    require(text.startswith(": ", pos))
                    pos += 2
                pos, _kind = node(pos, depth+1)
                if text.startswith(end_ch, pos):
                    return pos+1, "yaml"
                require(text.startswith(", ", pos))
                pos += 2
        end = pos
        while end < len(text) and text[end] not in ",]}":
            end += 1
        token = text[pos:end]
        if token in {"true", "false"} or decimal(token):
            return end, "scalar"
        if token == "null":
            return end, "yaml"
        try:
            journal_date(token)
        except Invalid:
            if NUMERIC_TOKEN.fullmatch(token):
                return end, "yaml"
            metadata_reference(token)
        return end, "scalar"

    end, kind = node(0, 0)
    require(end == len(text) and kind == "yaml")


def metadata(obj):
    require(isinstance(obj, dict))
    for cell in obj.values():
        members(cell, "type value")
        kind, val = string(cell["type"]), string(cell["value"])
        require(kind and ":" not in kind and not controls(kind) and len(val.encode()) <= 2**20)
        if kind == "bool":
            require(val in {"true", "false"})
        elif kind == "number":
            require(decimal(val))
        elif kind == "date":
            journal_date(val)
        elif kind == "ref":
            metadata_reference(val)
        elif kind == "yaml":
            yaml_flow(val)


def versioned(obj, kind):
    require(isinstance(obj, dict))
    require("schemaVersion" in obj and "kind" in obj, "field")
    require(type(obj["schemaVersion"]) is int and obj["schemaVersion"] == 1, "version")
    require(obj["kind"] == kind)


def unique(values):
    require(len(values) == len(set(values)))


# Independently recognize unambiguous inline paragraphs used by the conformance
# corpus. Use a second CommonMark parser for general documents (code, images,
# references, HTML, escapes) instead of guessing links from their raw text.
INLINE = re.compile(r"(!?)\[([\w -]*)\]\(([a-z]+:[a-zA-Z0-9/:-]+)\)")
PLAIN = re.compile(r"[\w ,.:;-]+")


def inline_destinations(source):
    result = []
    for line in source.splitlines():
        if line.startswith((" ", "-", ":")) or line.endswith("  "):
            break
        pos = 0
        while pos < len(line):
            link = INLINE.match(line, pos)
            if link:
                if not link[1]:
                    result.append(link[3])
                pos = link.end()
                continue
            plain = PLAIN.match(line, pos)
            if not plain:
                break
            pos = plain.end()
        if pos != len(line):
            break
    else:
        return result

    return None


def markdown_targets(source):
    if "[" not in source and "<" not in source:
        return []
    links = inline_destinations(source)
    if links is None:
        from markdown_oracle import destinations
        links = destinations(source)
    result = []
    for uri in links:
        if uri.startswith("privatale:"):
            target = uri[len("privatale:"):]
            try:
                reference(target)
            except Invalid:
                continue
            if target not in result:
                result.append(target)
    return result


def tags(obj):
    for tag in array(obj["tags"]):
        members(tag, "ref name aliases")
        reference(tag["ref"], "tags")
        require(tag["name"] is None or type(tag["name"]) is str)
        aliases = [string(item) for item in array(tag["aliases"])]
        require(aliases == sorted(set(aliases)))
    unique([tag["ref"] for tag in obj["tags"]])


def attachments(obj):
    for attachment in array(obj["attachments"]):
        members(attachment, "id", "fileName")
        identifier(attachment["id"])
        if "fileName" in attachment:
            name = string(attachment["fileName"])
            require(name not in ("", ".", "..") and "/" not in name and "\\" not in name and not controls(name))
    unique([attachment["id"] for attachment in obj["attachments"]])


def journal(obj):
    versioned(obj, "journal")
    members(obj, "schemaVersion kind id createdAt createdBy revision markdown deleted needsReview tags internalLinks attachments meta",
            "entryDate parent copyOf copyOfRevision importedFrom sourceInstance sourceId")
    identifier(obj["id"])
    identifier(obj["createdBy"])
    u64(obj["createdAt"])
    u64(obj["revision"], 1)
    string(obj["markdown"])
    require(type(obj["deleted"]) is bool and type(obj["needsReview"]) is bool)
    if "entryDate" in obj:
        journal_date(obj["entryDate"])
    if "parent" in obj:
        reference(obj["parent"], "journal")
    require(("copyOf" in obj) == ("copyOfRevision" in obj))
    if "copyOf" in obj:
        reference(obj["copyOf"], "journal")
        require(obj["copyOf"] != "journal/"+obj["id"])
        u64(obj["copyOfRevision"], 1)
    origin = {"importedFrom", "sourceInstance", "sourceId"} & obj.keys()
    require(len(origin) in (0, 3))
    for k in origin:
        require(string(obj[k]) and not controls(obj[k]))
    tags(obj)
    for link in array(obj["internalLinks"]):
        members(link, "ref state")
        reference(link["ref"])
        require(string(link["state"]) in ("active", "trashed", "purged", "unknown"))
    require([link["ref"] for link in obj["internalLinks"]] == markdown_targets(obj["markdown"]))
    attachments(obj)
    metadata(obj["meta"])


EXPORT_MODULES = {"contacts", "finance", "tags"}


def finance_history(obj):
    from graphlib import TopologicalSorter, CycleError
    hdr = obj["header"]
    require(type(hdr) is dict and "kind" in hdr, "field")
    account = hdr["kind"] == "account"
    require(account or hdr["kind"] == "posting")
    members(hdr, "kind unit" if account else "kind unit debit credit")
    members(hdr["unit"], "currency scale")
    scale = hdr["unit"]["scale"]
    u64(scale)
    require(scale <= 18 and re.fullmatch("[A-Z]{3}", string(hdr["unit"]["currency"])))
    if not account:
        require(hdr["debit"] != hdr["credit"])
        for side in ("credit", "debit"):
            if hdr[side] is not None:
                reference(hdr[side], "finance")
    versions = obj["versions"]
    require(type(versions) is dict and obj["id"] in versions)
    graph = {}
    for key, version in versions.items():
        identifier(key)
        members(version, "value parents")
        parents = array(version["parents"])
        for parent in parents:
            identifier(parent)
            require(parent in versions)
        require(parents == sorted(set(parents)) and (key == obj["id"]) == (not parents))
        require((version["value"] is None) == (obj["value"] is None))
        if version["value"] is None:
            graph[key] = parents
            continue
        val = string(version["value"])
        if account:
            require(val.strip() and len(val.encode()) <= 256 and not controls(val))
        else:
            pattern = r"(?:0|[1-9][0-9]*)" + (rf"\.[0-9]{{{scale}}}" if scale else "")
            require(re.fullmatch(pattern, val) and len(val) <= 40 and 0 < int(val.replace(".", "")) < 2**127)
        graph[key] = parents
    for key, parents in graph.items():
        if len(parents) > 1:
            require(any(versions[p]["value"] == versions[key]["value"] for p in parents))

    # Each resolution extends the longest shared decision prefix of its parents.
    ancestors = {}
    def shared(keys):
        common, *others = keys
        for other in others:
            while common != other:
                left, right = ancestors[common], ancestors[other]
                if left[0] >= right[0]:
                    common = left[1]
                if right[0] >= left[0]:
                    other = right[1]
        return common

    try:
        for key in TopologicalSorter(graph).static_order():
            if graph[key]:
                parent = shared(graph[key])
                ancestors[key] = (ancestors[parent][0] + 1, parent)
            else:
                ancestors[key] = (0, None)
    except CycleError as exc:
        raise Invalid("value") from exc
    heads = sorted(versions.keys() - {p for parents in graph.values() for p in parents})
    for key in array(obj["heads"]):
        identifier(key)
    identifier(obj["agreedVersion"])
    agreed = shared(heads)
    require(obj["heads"] == heads and obj["agreedVersion"] == agreed)
    require(obj["value"] == versions[agreed]["value"] and obj["needsReview"] is (len(heads) > 1))


def module_record(obj):
    label = obj["kind"]
    require(label in EXPORT_MODULES)
    versioned(obj, label)
    base = "schemaVersion kind id revision deleted "
    require("id" in obj, "field")
    identifier(obj["id"])
    if label == "finance":
        members(obj, base + "header versions heads value agreedVersion needsReview tags attachments", "entryDate")
        tags(obj)
        attachments(obj)
        if "entryDate" in obj:
            journal_date(obj["entryDate"])
        finance_history(obj)
    elif label == "contacts":
        members(obj, base + "fields links needsReview", "entryDate")
        if "entryDate" in obj:
            journal_date(obj["entryDate"])
        fields = obj["fields"]
        members(fields, "name", "email phone")
        ids = set()
        for choices in fields.values():
            require(type(choices) is dict and choices)
            require(all(v is None for v in choices.values()) or all(v is not None for v in choices.values()))
            for key, val in choices.items():
                identifier(key)
                require(key not in ids and (val is None or (string(val).strip() and len(val.encode()) <= 1024 and not controls(val))))
                ids.add(key)
        require(obj["needsReview"] is any(len(c) > 1 for c in fields.values()))
        require(type(obj["links"]) is dict)
        for target, state in obj["links"].items():
            reference(target, "contacts")
            require(state in ("active", "trashed", "purged", "unknown"))
    else:
        members(obj, base + "name", "parent aliasOf")
        name = string(obj["name"])
        require(name.strip() and len(name.encode()) <= 1024 and not any(controls(c) and not c.isspace() for c in name))
        for key in ("parent", "aliasOf"):
            if key in obj:
                reference(obj[key], "tags")
        if "aliasOf" in obj:
            require(obj["aliasOf"] < "tags/" + obj["id"])
    identifier(obj["id"])
    u64(obj["revision"], 1)
    require(type(obj["deleted"]) is bool)


def manifest(obj):
    versioned(obj, "manifest")
    members(obj, "schemaVersion kind records files omittedEncryptedOnly omittedSensitive", "disabledModules modules")
    disabled = array(obj.get("disabledModules", []))
    require(("disabledModules" not in obj or disabled) and all(type(m) is str and m in EXPORT_MODULES | {"journal"} for m in disabled))
    require(disabled == sorted(set(disabled)))
    modules = obj.get("modules", {})
    require(type(modules) is dict and ("modules" not in obj or modules))
    for label, ids in modules.items():
        require(label in EXPORT_MODULES and label not in disabled)
        for key in array(ids):
            identifier(key)
        require(ids == sorted(set(ids)))
    u64(obj["omittedEncryptedOnly"])
    u64(obj["omittedSensitive"])
    records = array(obj["records"])
    for record in records:
        identifier(record)
    require(records == sorted(set(records)))
    files = array(obj["files"])
    require(not records or "journal" not in disabled)
    for name in files:
        match = re.fullmatch(r"(finance/)?([0-9a-f]{32})-([0-9a-f]{32})\.bin", name) if type(name) is str else None
        require(match is not None, "id")
        identifier(match[2])
        identifier(match[3])
        require(match[2] in (modules.get("finance", []) if match[1] else records))
    require(files == sorted(set(files)))


def omitted_sensitive(row):
    if row["kind"] == "contacts":
        return sum(v is None for choices in row["fields"].values() for v in choices.values())
    if row["kind"] == "finance":
        return sum(version["value"] is None for version in row["versions"].values())
    return 0


def bundle(obj):
    versioned(obj, "bundle")
    members(obj, "schemaVersion kind entries manifest files", "entriesByModule")
    info = obj["manifest"]
    manifest(info)
    groups = obj.get("entriesByModule", {})
    modules = info.get("modules", {})
    require(type(groups) is dict and groups.keys() == modules.keys() and ("entriesByModule" not in obj or groups))
    for label, rows in groups.items():
        for row in array(rows):
            versioned(row, label)
            module_record(row)
        require([r["id"] for r in rows] == modules[label])
    require(sum(omitted_sensitive(r) for rows in groups.values() for r in rows) == info["omittedSensitive"])
    available = {"finance/"+row["id"]+"-"+a["id"]+".bin" for row in groups.get("finance", []) for a in row["attachments"]}
    for entry in array(obj["entries"]):
        journal(entry)
        for attachment in entry["attachments"]:
            available.add(entry["id"] + "-" + attachment["id"] + ".bin")
    require([entry["id"] for entry in obj["entries"]] == info["records"])
    require(type(obj["files"]) is dict and set(obj["files"]) == set(info["files"]) <= available)
    for blob in obj["files"].values():
        require(re.fullmatch("(?:[a-f0-9]{2})*", string(blob)) is not None)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


SCHEMA_PATH = Path(__file__).resolve().parents[2] / "docs/protocol/export-json-v1.schema.json"
# The subset of JSON Schema 2020-12 that the published schema uses. A new
# keyword must be implemented here before the schema may use it.
SCHEMA_KEYWORDS = {
    "$schema", "$defs", "$ref", "type", "const", "enum", "pattern", "minLength", "minimum", "maximum",
    "items", "minItems", "uniqueItems", "properties", "required", "additionalProperties", "propertyNames",
    "minProperties", "dependentRequired", "allOf", "oneOf", "if", "then",
}
# Invalid vectors whose defect JSON Schema cannot state: calendar days, cross-field
# rules, canonical text and counts. The published schema accepts these; it must
# reject every other invalid vector.
SCHEMA_CANNOT_REJECT = {
    "invalid-value-calendar.json", "invalid-value-contacts-review.json",
    "invalid-value-disabled-selected.json", "invalid-value-finance-heads.json",
    "invalid-value-missing-internal-link.json", "invalid-value-noncanonical-yaml.json",
    "invalid-value-reversed-period.json", "invalid-value-sensitive-count.json",
    "invalid-value-yaml-reference.json",
}
_schema = None


def published_schema():
    """Read the published schema once and refuse keywords this checker lacks."""
    global _schema
    if _schema is not None:
        return _schema
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)

    def check(node):
        if type(node) is bool:
            return
        require(type(node) is dict and node.keys() <= SCHEMA_KEYWORDS, "schema")
        for key in ("properties", "$defs"):
            for child in node.get(key, {}).values():
                check(child)
        for key in ("allOf", "oneOf"):
            for child in node.get(key, []):
                check(child)
        for key in ("if", "then", "items", "propertyNames", "additionalProperties"):
            if key in node:
                check(node[key])
        if "$ref" in node:
            require(node["$ref"].startswith("#/$defs/") and node["$ref"][8:] in schema["$defs"], "schema")

    check(schema)
    _schema = schema
    return schema


def json_type(value):
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if type(value) is int or (type(value) is float and value.is_integer()):
        return "integer"
    return {float: "number", str: "string", list: "array", dict: "object"}[type(value)]


def json_equal(a, b):
    kinds = {json_type(a), json_type(b)}
    if kinds <= {"integer", "number"}:
        return a == b
    if len(kinds) != 1:
        return False
    if type(a) is list:
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if type(a) is dict:
        return a.keys() == b.keys() and all(json_equal(a[key], b[key]) for key in a)
    return a == b


def pattern_matches(pattern, text):
    # ECMAScript `$` matches only at the end; Python's also matches before a final newline.
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + "\\Z"
    return re.search(pattern, text) is not None


def schema_accepts(schema, node, value):
    """Evaluate one schema node; `schema` is the root that holds `$defs`."""
    if type(node) is bool:
        return node

    def accepts(child, item):
        return schema_accepts(schema, child, item)

    kind = json_type(value)
    if "$ref" in node and not accepts(schema["$defs"][node["$ref"][8:]], value):
        return False
    if "type" in node:
        wanted = node["type"] if type(node["type"]) is list else [node["type"]]
        if kind not in wanted and not (kind == "integer" and "number" in wanted):
            return False
    if "const" in node and not json_equal(node["const"], value):
        return False
    if "enum" in node and not any(json_equal(item, value) for item in node["enum"]):
        return False
    if kind in ("integer", "number"):
        if "minimum" in node and value < node["minimum"]:
            return False
        if "maximum" in node and value > node["maximum"]:
            return False
    elif kind == "string":
        if len(value) < node.get("minLength", 0):
            return False
        if "pattern" in node and not pattern_matches(node["pattern"], value):
            return False
    elif kind == "array":
        if len(value) < node.get("minItems", 0):
            return False
        if "items" in node and not all(accepts(node["items"], item) for item in value):
            return False
        if node.get("uniqueItems") and any(json_equal(a, b) for i, a in enumerate(value) for b in value[:i]):
            return False
    elif kind == "object":
        if len(value) < node.get("minProperties", 0) or not set(node.get("required", ())) <= value.keys():
            return False
        for key, needed in node.get("dependentRequired", {}).items():
            if key in value and not set(needed) <= value.keys():
                return False
        properties = node.get("properties", {})
        if not all(accepts(child, value[key]) for key, child in properties.items() if key in value):
            return False
        if "additionalProperties" in node and not all(
                accepts(node["additionalProperties"], item) for key, item in value.items() if key not in properties):
            return False
        if "propertyNames" in node and not all(accepts(node["propertyNames"], key) for key in value):
            return False
    if not all(accepts(child, value) for child in node.get("allOf", ())):
        return False
    if "oneOf" in node and sum(accepts(child, value) for child in node["oneOf"]) != 1:
        return False
    if "if" in node and "then" in node and accepts(node["if"], value) and not accepts(node["then"], value):
        return False
    return True


def read(path):
    raw = path.read_bytes()
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
        require(type(obj) is dict and "kind" in obj, "field")
        require("schemaVersion" in obj, "field")
        require(type(obj["schemaVersion"]) is int and obj["schemaVersion"] == 1, "version")
        handlers = {"manifest": manifest, "journal": journal, "bundle": bundle}
        handlers.update(dict.fromkeys(EXPORT_MODULES, module_record))
        require(type(obj["kind"]) is str and obj["kind"] in handlers)
        handlers[obj["kind"]](obj)
        require(raw == canonical(obj))
        schema = published_schema()
        require(schema_accepts(schema, schema, obj), "schema")
    except Invalid:
        raise
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise Invalid("value") from exc
    return obj


def check_directory(path):
    manifest_path = path / "manifest.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink())
    info = read(manifest_path)
    manifest(info)
    expected = {"manifest.json", *(did+".json" for did in info["records"]), *(name for name in info["files"] if "/" not in name)}
    modules = info.get("modules", {})
    available = set()
    hidden = 0
    for label, ids in modules.items():
        directory = path / label
        require(not directory.is_symlink() and directory.is_dir())
        blobs = {name.split("/")[1] for name in info["files"] if name.startswith(label+"/")}
        require({f.name for f in directory.iterdir()} == {key+".json" for key in ids} | blobs)
        require(all(f.is_file() and not f.is_symlink() for f in directory.iterdir()))
        for key in ids:
            file = directory / (key+".json")
            require(file.is_file() and not file.is_symlink())
            row = read(file)
            hidden += omitted_sensitive(row)
            require(row["kind"] == label and row["id"] == key)
            available.update(label+"/"+key+"-"+a["id"]+".bin" for a in row.get("attachments", []))
    require(hidden == info["omittedSensitive"])
    expected.update(modules)
    actual = list(path.iterdir())
    require({item.name for item in actual} == expected)
    require(all(item.is_file() and not item.is_symlink() for item in actual if item.name not in modules))
    for did in info["records"]:
        record = read(path / (did + ".json"))
        journal(record)
        require(record["id"] == did)
        available.update(did+"-"+a["id"]+".bin" for a in record["attachments"])
    require(set(info["files"]) <= available)


def main(args):
    if args:
        for name in args:
            path = Path(name)
            check_directory(path) if path.is_dir() else read(path)
        print(f"PASS: {len(args)} canonical export input(s)")
        return
    valid = sorted(ROOT.glob("valid-*.json"))
    invalid = sorted(ROOT.glob("invalid-*.json"))
    require(valid and invalid)
    for path in valid:
        read(path)
    for path in invalid:
        expected = path.name.split("-", 2)[1]
        try:
            read(path)
        except Invalid as exc:
            if exc.code != expected:
                raise SystemExit(f"{path.name}: expected {expected}, got {exc.code}") from exc
        else:
            raise SystemExit(f"{path.name}: expected {expected}, accepted")
    schema = published_schema()
    for path in invalid:
        try:
            obj = json.loads(path.read_bytes().decode("utf-8"))
        except ValueError:
            continue
        if schema_accepts(schema, schema, obj) != (path.name in SCHEMA_CANNOT_REJECT):
            raise SystemExit(f"{path.name}: unexpected result from the published schema")
    print(f"PASS: {len(valid)} canonical export vectors, {len(invalid)} expected validation errors, "
          f"published schema checked on {len(valid) + len(invalid)} vectors")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, Invalid) as exc:
        raise SystemExit(f"Invalid export: {exc}") from exc
