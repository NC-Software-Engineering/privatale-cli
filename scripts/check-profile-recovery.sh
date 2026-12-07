#!/bin/sh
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
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/profile-recovery}"
cargo build --locked --offline -p privatale-cli --bin privatale
python3 - <<'PY'
import errno, fcntl, json, os, pathlib, pty, re, select, subprocess, tempfile, termios
with tempfile.TemporaryDirectory(dir='/dev/shm') as temp:
    base = pathlib.Path(temp)
    cmd = [str(pathlib.Path(os.environ['CARGO_TARGET_DIR'])/'debug/privatale'),'--data-dir',temp+'/data','--key-dir',temp+'/keys','--runtime-dir',temp+'/run']
    password = b'synthetic-local-profile-password\n'
    def invoke(args, data=b'', ok=True, **kwargs):
        result=subprocess.run(cmd+args,input=data,capture_output=True,start_new_session=True,timeout=120,**kwargs)
        if (result.returncode==0)!=ok: raise AssertionError('unexpected command status: '+args[0])
        return result
    try:
        for machine in (False, True):
            name='synthetic-json' if machine else 'synthetic-plain'
            profile=['--profile',name]; init=profile+(['--json'] if machine else [])+['profile','init','--headless','--password-stdin']
            invoke(init,password,False); root=base/'data'/name
            assert not root.exists()
            rd,wr=os.pipe()
            try:
                made=invoke(init+['--recovery-code-fd',str(wr)],password,pass_fds=(wr,)); code=os.read(rd,256).strip()
            finally: os.close(rd); os.close(wr)
            assert code and code not in made.stderr and code not in made.stdout
            assert (json.loads(made.stdout)=={'result':'created'} if machine else made.stdout==b'created\n')
            assert (root/'recovery.pte').stat().st_mode & 0o777 == 0o600
            config=json.loads((root/'profile.json').read_bytes())
            assert set(config)=={'version','owner','device','store_id','credential','headless','envelope'}
            assert len(config['envelope'])==328 and code not in (root/'profile.json').read_bytes()
            assert 'recoveryMissing' not in json.loads(invoke(profile+['--json','status']).stdout)
            invoke(profile+['unlock','--password-stdin'],password)
            def blocked():
                for op in (['add'],['new'],['edit','00112233445566778899aabbccddeeff']):
                    res=invoke(profile+op,b'synthetic document',False)
                    assert b'E_PROFILE_CONFIRM_REQUIRED' in res.stderr and code not in res.stderr
            blocked(); invoke(profile+['profile','confirm','--code-stdin'],b'wrong\n',False); blocked()
            # Hold the frontend at a partial stdin line while its argv/environment
            # are live. Only the synthetic child's proc entries are inspected.
            with subprocess.Popen(cmd+profile+['profile','confirm','--code-stdin'], stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as proc:
                proc.stdin.write(code); proc.stdin.flush()
                entries=pathlib.Path('/proc')/str(proc.pid)
                argv=(entries/'cmdline').read_bytes(); env=(entries/'environ').read_bytes()
                assert b'--code-stdin' in argv and env and code not in argv and code not in env
                stdout,stderr=proc.communicate(b'\n',timeout=60)
                assert proc.returncode==0 and code not in stdout and code not in stderr
            invoke(profile+['add'],b'synthetic document')
            assert code not in invoke(profile+['doctor']).stdout
            invoke(profile+['agent','stop'])
        # Reconstruct the v1 vault shape in an isolated synthetic fixture;
        # the database, marker binding and wrapped credentials are unchanged.
        old = 'synthetic-plain'
        vault_path=base/'keys'/f'{old}.json'
        vault=json.loads(vault_path.read_bytes()); assert vault.pop('recovery') and vault['version']==2
        vault['version']=1; vault_path.write_text(json.dumps(vault))
        (base/'data'/old/'recovery.pte').rename(base/'fixture-only-unused-envelope')
        old_args=['--profile',old]
        invoke(old_args+['unlock','--password-stdin'],password)
        assert json.loads(invoke(old_args+['--json','status']).stdout)['recoveryMissing'] is True
        invoke(old_args+['add'],b'legacy synthetic write')
        invoke(old_args+['lock']); assert 'recoveryMissing' not in json.loads(invoke(old_args+['--json','status']).stdout)
        invoke(old_args+['agent','stop'])
        # Give the child a controlling terminal while keeping stdout/stderr captured.
        master, slave = pty.openpty()
        def attach_terminal():
            os.setsid(); fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        try:
            result=subprocess.run(cmd+['--profile','synthetic-tty','profile','init','--headless','--password-stdin'],input=password,capture_output=True,pass_fds=(slave,),preexec_fn=attach_terminal,timeout=120)
            os.close(slave); slave=None
            assert result.returncode==0 and result.stdout==b'created\n'
            text=b''
            while select.select([master],[],[],1)[0]:
                try: chunk=os.read(master,1024)
                except OSError as e:
                    if e.errno==errno.EIO: break
                    raise
                if not chunk: break
                text+=chunk
            codes=re.findall(rb'(?<![0-9a-f])(?:[0-9a-f]{4}-){15}[0-9a-f]{4}(?![0-9a-f])',text)
            assert len(codes)==1 and codes[0] not in result.stderr and b'profile confirm' in text
        finally:
            os.close(master)
            if slave is not None: os.close(slave)
    finally:
        for name in ('synthetic-json','synthetic-plain','synthetic-tty'):
            subprocess.run(cmd+['--profile',name,'agent','stop'],capture_output=True,timeout=10)
PY
echo 'PASS: local profile recovery code by descriptor and terminal, confirmation gate and process isolation'
