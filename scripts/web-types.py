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
"""Generate and validate the Worker contract, independently of low-level glue."""
from pathlib import Path
import hashlib
import subprocess
import json
import re
import sys

root = Path(__file__).resolve().parents[1]
web = root / 'platforms/web'
version = 6
# Each operation has one request fragment and one result.
api = {
    'change-password': ('{password:string,newPassword:string}', 'true'),
    'profile-status': ('{}','{confirmed:boolean,rotationPending:boolean,formatChecked:boolean,quarantined:Decimal,unsent:Decimal}'),
    'upload-status': ('{}',"Array<Id & {attachment:string,state:'pending'}>"),
    'capabilities': ('{}','string[]'),
    'contact-create': ('{name:string,date:string}','Contact'),
    'contact-show': ('Id & {showSensitive?:boolean}','Contact'),
    'contact-list': ('{page?:PageRequest,showSensitive?:boolean}','Page<Row & Record<string,unknown>>'),
    'contact-set': ('Id & {field:Field,value:string}','Contact'),
    'contact-link': ('Id & {target:string}','Contact'),
    'contact-unlink': ('Id & {target:string}','Contact'),
    'contact-delete': ('Id','Contact'),
    'contact-resolve': ('Id & {field:Field,heads:string[],choose:string}','Contact'),
    'finance-account': ('{name:string,date:string,currency:string,scale:number,tag?:string}','Finance'),
    'finance-posting': ('{date:string,debit?:string,credit?:string,amount:string,tag?:string}','Finance'),
    'finance-show': ('Id & {showSensitive?:boolean}','Finance'),
    'finance-list': ('{page?:PageRequest,showSensitive?:boolean}','Page<Row & Record<string,unknown>>'),
    'finance-balance': ('Id & {showSensitive?:boolean}','{account:string,currency:string,scale:Decimal,balance?:string,hiddenSensitive?:Decimal}'),
    'finance-correct': ('Id & {base:string,value:string}','Finance'),
    'finance-resolve': ('Id & {heads:string[],choose:string}','Finance'),
    'backup': ('{code:string,output:WritableStream<Uint8Array>}','true'),
    'export-json': ('{confirmed:true,includeSensitive?:boolean,filters?:{since?:string,until?:string,tag?:string,module?:string},output:WritableStream<Uint8Array>}','true'),
    'attachment-add': ('Write & {file:Blob,name?:string,mime:string,caption?:string}','string'),
    'attachment-get': ('Id & {attachment:string,output:WritableStream<Uint8Array>}','true'),
    'attachment-preview': ('Id & {attachment:string,output:WritableStream<Uint8Array>}','true'),
    'attachment-list': ('Id','Array<Id & {mime:string,size:Decimal,name:string|null,caption:string,preview:boolean}>'),
    'media-cache': ('{bytes:Decimal}','true'),
    'status': ('{}', '"uninitialized" | "locked" | "unlocked"'),
    'create': ('{password:string}', '{code:string}'),
    'confirm': ('{code:string}', 'true'),
    'join': ('{code:string, password:string}', 'true'),
    'unlock': ('({password:string,code?:never}|{code:string,password?:never})', 'true'),
    'lock': ('{}','true'),
    'devices': ('{}','Device[]'),
    'takeover': ('{}','true'),
    'rotate-key': ('{confirmed:true}','true'),
    'revoke': ('{id:string,confirmed:true}','true'),
    'sync': ('{}','{journal:Sync,tags:Sync,contacts:Sync,finance:Sync}'),
    'add': ('{date:string,body:string,parent?:string,tags?:string[]}', 'string'),
    'show': ('Id','Text'),
    'begin-edit': ('Id','Text'),
    'describe': ('Id','Row & {text:string}'),
    'markdown': ('{body:string}','Tree'),
    'summaries': ('{ids:string[]}','Array<Row & {createdAt:Decimal,excerpt:string|null,tags:Array<Id & {name:string|null}>}>'),
    'list': ('{}','Row[]'),
    'calendar': ('{page?:PageRequest}','Page<Row>'),
    'trash-list': ('{page?:PageRequest}','Page<Row>'),
    'search': ('{query:string,mode?:"query"|""}','{ids:string[]}'),
    'edit': ('Write & {body:string}','string'),
    'edit-replace': ('Write & {patch:{find:string,replace:string}}','string'),
    'edit-date': ('Write & {date:string}','string'),
    'move': ('Write & {parent:string|null}','string'),
    'remove': ('Write','true'),
    'trash-restore': ('Write','true'),
    'forget': ('Write','string'),
    'purge': ('Write','true'),
    'purge-discard-unapplied': ('Write','true'),
    'sync-reviews': ('{}','Review[]'),
    'resolve-entry-review': ('Write & {choice:"keep-deleted"|"restore"}','true'),
    'resolve-sync-review': ('Write & {sequence:Decimal,choice:"accept-remote"|"keep-copy"}','{copy:string|null,followersDeferred:boolean}'),
    'tags': ('{limit?:number,cursor?:string}','Page<Tag>'),
    'tag-create': ('{name:string,parent?:string}','Tag'),
    'tag-rename': ('Id & {name:string}','Tag'),
    'tag-move': ('Id & {parent:string|null}','Tag'),
    'tag-delete': ('Id','Tag'),
    'tag-purge': ('Id & {confirmed:true}','Id & {purged:true}'),
    'set-tag': ('Write & {tag:string,present:boolean}','true')
}
types = """
export type Decimal = `${bigint}`
type Id = {id:string}
type Field = "name"|"email"|"phone"
type Contact = Id & {deleted:boolean,needsReview:boolean,fields?:Partial<Record<Field,Record<string,string>>>,links?:Record<string,string>,hiddenSensitive?:Decimal}
type Finance = Write & {date:string,header:Record<string,unknown>,needsReview:boolean,agreedVersion:string,heads:Array<Id & {value?:string}>,value?:string,hiddenSensitive?:Decimal}
type Write = Id & {revision:Decimal}
type Text = {body:string,revision:Decimal}
type Row = Write & {date:string,deleted:boolean,needsReview:boolean,copyOf?:string,copyOfRevision?:Decimal,
  purgeEligibleAt?:Decimal,parent?:string|null,depth?:Decimal,storedParent?:string|null,parentState?:string|null}
type PageRequest = {limit?:number, cursor?:string, parent?:string, tree?:boolean, undated?:boolean, since?:string, until?:string, tag?:string}
type Page<T> = {items:T[],nextCursor:string|null}
type Tag = Id & {name:string|null,status:string,parent?:string|null,aliasOf?:string|null}
type Device = Id & {this:boolean,status:string,lastSeenAt:string,stale:boolean}
type Review = {source:string,revision:Decimal,sequence:Decimal,purge:boolean}
type Sync = Record<'pushed'|'duplicates'|'rejected'|'held'|'mediaHeld'|'forgets'|'forgetsWaiting'|'received'|'applied'|
  'quarantined'|'parked'|'resets'|'compacted'|'purged'|'mediaUploaded'|'mediaReleased'|'notices'|'cursor',Decimal>
  & {unverifiedRevocations?:string[], needsReview:boolean,pendingDependencies:boolean}
type Element = 'paragraph'|'quote'|'item'|'tableHead'|'tableRow'|'tableCell'|'emphasis'|'strong'|'strikethrough'|'imageAlt'|'plain'
  | {heading:number}|{codeBlock:string}|{list:Decimal|null}|{table:('left'|'right'|'center'|'none')[]}
  | {link:'blocked'|{internal:string}|{confirmationRequired:string}}
export type Tree = {roots:number[],nodes:{node:'rule'|'softBreak'|'hardBreak'|{open:Element}|{text:string}|{code:string}|{checkbox:boolean},children:number[]}[]}
export type JournalEvent = {type:'documentChanged',id:string,stream:'journal'|'tags'|'finance'|'contacts'}|{type:'syncChanged',state:'running'|'idle'|'interrupted'}|{type:'locked'|'unlocked'}
export type Failure = {code:`E_${string}`}
export type Reply<T> = ({ok:true,value:T}|{ok:false,error:Failure}) & {events:JournalEvent[]}
"""
shared = types
for index, name in enumerate(('Inputs','Results')):
    types += f'export interface {name} {{\n'
    for op, pair in api.items():
        types += f"  '{op}': {pair[index]}\n"
    types += '}\n'
types += """
export type Command<K extends keyof Inputs = keyof Inputs> = K extends keyof Inputs ? {op:K} & Inputs[K] : never
export interface Journal {
  readonly coreApiVersion: VERSION
  request<C extends Command>(command:C,bearer?:string):Promise<Reply<Results[C['op']]>>
  close():void
}
export function storagePersistence(request?:boolean):Promise<'persistent'|'best-effort'|'unknown'>
export function storageStatus(journal:Journal,options?:{request?:boolean,previouslyEnrolled?:boolean}):Promise<{
  persistence:'persistent'|'best-effort'|'unknown',unsent:Decimal|null,warnings:Array<'eviction-risk'|'unsent-changes'|'possible-data-loss'>
}>
export function openJournal(options?:{renew?:()=>Promise<string|undefined>}):Promise<Journal>
""".replace('VERSION',str(version))
shared += types[types.index('export type Command<'):]
rust = (root/'crates/privatale-wasm/src/lib.rs').read_text()
if not re.search(r'fn version\(\)\s*->\s*u32\s*\{\s*'+str(version)+r'\s*}',rust):
    sys.exit('Worker API version mismatch')
arms = re.findall(r'^\s*((?:"[a-z-]+"(?:\s*\|\s*)?)+)\s*=>', rust, re.M)
commands = {op for arm in arms for op in re.findall(r'"([a-z-]+)"', arm)}
commands.update(re.findall(r'cmd == "([a-z-]+)"',rust))
if commands != set(api):
    sys.exit(f'Worker operation mismatch {sorted(commands ^ set(api))}')
header = '\n'.join((web/'client.mjs').read_text().splitlines()[:16])
content = header+'\n// Generated by scripts/web-types.py\n'+types
# Keep a machine-readable compatibility baseline independent of prose and formatting.
baseline = web/f'contract-v{version}.json'
lock = baseline.with_suffix('.sha256')
generate = '--generate' in sys.argv
if not baseline.exists() and generate and not lock.exists():
    baseline.write_text(json.dumps({'types': shared, 'api': api}, indent=2, sort_keys=True)+'\n')
    lock.write_text(hashlib.sha256(baseline.read_bytes()).hexdigest()+'\n')
if hashlib.sha256(baseline.read_bytes()).hexdigest()!=lock.read_text().strip():
    sys.exit('Changed Worker API baseline')
old = json.loads(baseline.read_text())
if old['types']!=shared or any(list(api.get(op, ()))!=pair for op,pair in old['api'].items()):
    sys.exit('Incompatible Worker contract. Increment coreApiVersion before generation.')
operations = root/'crates/privatale-wasm/src/operations.json'
names = json.dumps(sorted(api), indent=2)+'\n'
if generate:
    operations.write_text(names)
if operations.read_text()!=names:
    sys.exit('Stale Worker capabilities')
doc = root/'docs/architecture/core-operations-v1.md'
marker = '### Worker signatures\n'
intro, found, _ = doc.read_text().partition(marker)
if not found:
    sys.exit('Missing Worker signature table')
table = ['','The types below are defined in [client.d.mts](../../platforms/web/client.d.mts).',
         'Every request also contains the operation name in `op`.','',
         '| Operation | Input | Success value |', '| --- | --- | --- |']
for op, (request, response) in sorted(api.items()):
    table.append('| `'+op+'` | `'+request.replace('|','\\|')+'` | `'+response.replace('|','\\|')+'` |')
end = '<!-- end worker signatures -->'
suffix = doc.read_text().partition(end)[2] if end in doc.read_text() else '\n'
expected = intro+marker+'\n'.join(table)+'\n'+end+suffix
if generate:
    doc.write_text(expected)
if doc.read_text()!=expected:
    sys.exit('Stale Worker signature table')
dest = web/'client.d.mts'
if '--generate' in sys.argv:
    dest.write_text(content)
if dest.read_text()!=content:
    sys.exit('Stale TypeScript declarations')
print(f'PASS coreApiVersion {version}, {len(api)} operations')

def compatible(before, after):
    def split(source):
        number = int(re.search(r'readonly coreApiVersion: (\d+)', source)[1])
        fields = {}
        for name in ('Inputs', 'Results'):
            start = 'export interface '+name+' {\n'
            prefix, rest = source.split(start)
            body, tail = rest.split('\n}', 1)
            fields[name] = dict(re.findall(r"^  '([a-z-]+)': (.+)$", body, re.M))
            if len(fields[name]) != len(body.splitlines()):
                raise ValueError('Unrecognized Worker signature')
            source = prefix+start+tail
        return number, fields, source[source.index('export type Decimal'):]
    v, old, shared = split(before)
    current, new, common = split(after)
    return current > v or (current == v and shared == common and all(
        new[kind].get(key) == value for kind in old for key,value in old[kind].items()))

added = content.replace("  'status':", "  'extra': true\n  'status':")
if (not compatible(content,added) or compatible(added,content)
        or compatible(content,content.replace("'status': {}", "'status': Id"))
        or compatible(content,content.replace('id:string','id:number'))):
    sys.exit('Worker compatibility self-test failed')
if '--base' in sys.argv:
    ref = sys.argv[sys.argv.index('--base')+1]
    path = dest.relative_to(root).as_posix()
    if subprocess.check_output(['git','ls-tree',ref,'--',path],cwd=root):
        previous = subprocess.check_output(['git','show',ref+':'+path],cwd=root,text=True)
        if not compatible(previous,content):
            sys.exit('Worker API regression against '+ref)

policy = (root/'crates/privatale-core/src/documents/attachments.rs').read_text()
values = {name.lower():json.loads(value.removeprefix('&')) for name,value in
          re.findall(r'pub const PREVIEW_(\w+): [^=]+ =\s*([^;]+);',policy)}
if set(values) != {'edge','quality_percent','mimes','type','limit'}:
    sys.exit('Incomplete preview policy')
module = web/'preview.mjs'
source = header+'\nexport default '+json.dumps(values,indent=2)+';\n'
if generate:
    module.write_text(source)
if module.read_text()!=source:
    sys.exit('Stale preview policy')
