// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
// A disposable real Chrome driven over the DevTools pipe. Linux only: the
// renderer processes are found through /proc.
import { spawn } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { EventEmitter } from 'node:events';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export class Chrome {
  #child;
  #pending = new Map();
  #events = new EventEmitter();
  #nextId = 0;
  #buffer = '';
  version = '';

  static async launch(profile) {
    const chrome = new Chrome();
    chrome.#child = spawn(process.env.CHROME_BIN || 'google-chrome', [
      '--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
      '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--disable-extensions',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', 'about:blank',
    ], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
    const child = chrome.#child;
    const lost = () => {
      for (const waiting of chrome.#pending.values()) waiting.reject(new Error('Browser exited'));
      chrome.#pending.clear();
    };
    for (const pipe of child.stdio.slice(2)) pipe.on('error', lost);
    child.once('error', lost);
    child.once('exit', lost);
    child.stderr.resume(); // Browser diagnostics are not the test result.
    child.stdio[4].setEncoding('utf8');
    child.stdio[4].on('data', chunk => {
      chrome.#buffer += chunk.toString();
      let index;
      while ((index = chrome.#buffer.indexOf('\0')) >= 0) {
        const message = JSON.parse(chrome.#buffer.slice(0, index));
        chrome.#buffer = chrome.#buffer.slice(index + 1);
        if (message.method) chrome.#events.emit(`${message.method}:${message.sessionId ?? ''}`, message);
        const waiting = chrome.#pending.get(message.id);
        if (waiting) {
          chrome.#pending.delete(message.id);
          if (message.error) waiting.reject(new Error('Browser command failed'));
          else waiting.resolve(message.result);
        }
      }
    });
    chrome.version = (await chrome.call('Browser.getVersion')).product;
    return chrome;
  }

  call(method, params = {}, sessionId) {
    const id = ++this.#nextId;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#child.stdio[3].write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
    });
  }

  /** Opens the address in a new tab and waits until it has loaded. */
  async page(url) {
    const { targetId } = await this.call('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await this.call('Target.attachToTarget', { targetId, flatten: true });
    await this.call('Page.enable', {}, sessionId);
    const loaded = new Promise(resolve => this.#events.once(`Page.loadEventFired:${sessionId}`, resolve));
    await this.call('Page.navigate', { url }, sessionId);
    await loaded;
    return { targetId, sessionId };
  }

  async closePage(page) {
    await this.call('Target.closeTarget', { targetId: page.targetId }).catch(() => undefined);
  }

  /** Evaluates an expression in the tab and returns the value of its promise. */
  async evaluate(page, expression) {
    const reply = await this.call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, page.sessionId);
    if (reply.exceptionDetails) throw new Error('Page expression failed');
    return reply.result.value;
  }

  /** Process IDs of the renderers that descend from this browser. */
  renderers() {
    const parents = new Map();
    for (const name of readdirSync('/proc')) {
      if (!/^\d+$/.test(name)) continue;
      try {
        const stat = readFileSync(`/proc/${name}/stat`, 'utf8');
        parents.set(Number(name), Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]));
      } catch { /* The process ended while the list was read. */ }
    }
    const found = [];
    for (const pid of parents.keys()) {
      let current = pid;
      while (current && current !== this.#child.pid) current = parents.get(current);
      if (current !== this.#child.pid) continue;
      try {
        if (readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes('--type=renderer')) found.push(pid);
      } catch { /* Ended. */ }
    }
    return found;
  }

  /**
   * Memory of the renderer that holds the most, in bytes: `own` is what the
   * process holds for itself (anonymous and shared memory, where the heaps and
   * WebAssembly memories are), `resident` also counts the pages of the browser
   * program shared with other processes, `peak` is the highest `resident`.
   */
  memory(pids = this.renderers()) {
    let largest = { own: 0, resident: 0, peak: 0 };
    for (const pid of pids) {
      try {
        const status = readFileSync(`/proc/${pid}/status`, 'utf8');
        const field = name => Number(status.match(new RegExp(`${name}:\\s+(\\d+) kB`))?.[1] ?? 0) * 1024;
        const memory = { own: field('RssAnon') + field('RssShmem'), resident: field('VmRSS'), peak: field('VmHWM') };
        if (memory.own > largest.own) largest = memory;
      } catch { /* Ended. */ }
    }
    return largest;
  }

  /** Stops every renderer at once, as a crash or a killed process would. */
  killRenderers() {
    let stopped = 0;
    for (const pid of this.renderers()) {
      try { process.kill(pid, 'SIGKILL'); stopped += 1; } catch { /* Ended. */ }
    }
    return stopped;
  }

  async close() {
    const child = this.#child;
    if (child.exitCode !== null || child.signalCode !== null) return;
    const done = new Promise(resolve => child.once('exit', resolve));
    this.call('Browser.close').catch(() => undefined);
    const force = setTimeout(() => child.kill('SIGKILL'), 5000);
    await done;
    clearTimeout(force);
    // The profile lock is released a moment after the process ends.
    await sleep(200);
  }
}
