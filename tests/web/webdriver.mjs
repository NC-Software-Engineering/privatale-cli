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

// Connect only to an explicitly started, local disposable WebDriver session.
// Keep a blank tab so closing the last fixture page does not end the session.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {request} from 'node:http';

export class Driver {
  static async launch(name){
    const capabilities={
      firefox:{browserName:'firefox','moz:firefoxOptions':{args:['-headless']}},
      safari:{browserName:'safari'},
      android:{browserName:'chrome','goog:chromeOptions':{androidPackage:'com.android.chrome'}}
    };
    if(!Object.hasOwn(capabilities,name))throw Error('unknown browser');
    const driver=new Driver();
    const session=await driver.call('POST','/session',{capabilities:{alwaysMatch:capabilities[name]}});
    driver.path='/session/'+encodeURIComponent(session.sessionId);
    try{
      const {browserName,browserVersion,platformName}=session.capabilities;
      if(!browserVersion||browserName.toLowerCase()!==capabilities[name].browserName ||
        (name==='android'&&platformName.toLowerCase()!=='android'))throw Error('wrong browser');
      driver.version=[browserName,browserVersion,platformName].join(' ');
      await driver.call('POST','/timeouts',{script:300000,pageLoad:60000});
      driver.blank=await driver.call('GET','/window');
      return driver;
    } catch(e){await driver.close();throw e;}
  }
  path='';
  closing;
  call(method,suffix,args,ms=suffix==='/execute/async'?315000:75000){
    const command=method+' '+(suffix||'/session');
    const body=args?JSON.stringify(args):'';
    return new Promise((resolve,reject)=>{
      const req=request({signal:AbortSignal.timeout(ms),hostname:'127.0.0.1',port:Number(process.env.WEB_DRIVER_PORT||4444),
        path:this.path+suffix,method,headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)}},
      res=>{
        let result='';
        res.setEncoding('utf8');
        res.on('data',part=>{result+=part;});
        res.on('error',()=>reject(Error('WebDriver '+command+' response interrupted')));
        res.on('end',()=>{
          let data;
          try{data=JSON.parse(result).value;}
          catch{reject(Error('WebDriver '+command+' invalid JSON'));return;}
          if(res.statusCode!==200){
            const known=['timeout','script timeout','invalid session id','no such window',
              'javascript error','unknown command','invalid argument','session not created'];
            const reason=known.includes(data?.error)?data.error:'command failed';
            reject(Error('WebDriver '+command+' HTTP '+res.statusCode+' '+reason));
          }else resolve(data);
        });
      });
      req.on('error',e=>{
        const code=e.name==='AbortError'?'deadline':/^[A-Z_]{1,32}$/.test(e.code||'')?e.code:'transport error';
        reject(Error('WebDriver '+command+' '+code));
      });
      req.end(body);
    });
  }
  switch(handle){return this.call('POST','/window',{handle});}
  async page(url){
    const {handle}=await this.call('POST','/window/new',{type:'tab'});
    await this.switch(handle);
    await this.call('POST','/url',{url});
    return handle;
  }
  async evaluate(handle,expression){
    await this.switch(handle);
    const script=`const done=arguments[arguments.length-1];
      Promise.resolve().then(()=>(${expression})).then(value=>done({value}),()=>done({failed:true}))`;
    const response=await this.call('POST','/execute/async',{script,args:[]});
    if(response.failed)throw Error('Page expression failed');
    return response.value;
  }
  async closePage(handle){
    await this.switch(handle);
    await this.call('DELETE','/window');
    await this.switch(this.blank);
  }
  close(){
    return this.closing??=this.call('DELETE','',undefined,10000);
  }
}

// Firefox exposes WebDriver BiDi directly. Keep the ephemeral profile,
// driver endpoint and the test server on the same machine.
export class Firefox {
  static async launch(profile){
    const instance=new Firefox();
    const child=instance.child=spawn(process.env.FIREFOX_BIN||'firefox',
      ['--headless','--no-remote','--profile',profile,'--remote-debugging-port','0'],
      {stdio:['ignore','pipe','pipe']});
    const failed=()=>instance.fail();
    child.once('error',failed);
    child.once('exit',failed);
    try{
      const {promise,resolve,reject}=Promise.withResolvers();
      const timer=setTimeout(()=>reject(Error('Browser exited')),30000);
      for(const stream of [child.stdout,child.stderr]){
        createInterface({input:stream}).on('line',line=>{
          const match=/WebDriver BiDi listening on ws:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)/.exec(line);
          if(match)resolve(Number(match[1]));
        });
      }
      child.once('exit',()=>reject(Error('Browser exited')));
      child.once('error',reject);
      const port=await promise.finally(()=>clearTimeout(timer));
      const socket=instance.socket=new WebSocket('ws://127.0.0.1:'+port+'/session');
      socket.onclose=socket.onerror=failed;
      socket.onmessage=({data})=>{
        const {id,result,type}=JSON.parse(data);
        const pending=instance.pending.get(id);
        if(!pending)return;
        instance.pending.delete(id);
        if(type==='success')pending.resolve(result);
        else pending.reject(Error('Browser command failed'));
      };
      await new Promise((ok,no)=>{socket.onopen=ok;socket.addEventListener('error',no,{once:true});});
      const {capabilities}=await instance.call('session.new',{capabilities:{}});
      instance.version=capabilities.browserName+' '+capabilities.browserVersion;
      return instance;
    } catch(e){await instance.close();throw e;}
  }
  serial=0;
  pending=new Map();
  fail(){
    for(const pending of this.pending.values())pending.reject(Error('Browser exited'));
    this.pending.clear();
  }
  call(method,params){
    const id=++this.serial;
    const pending=Promise.withResolvers();
    this.pending.set(id,pending);
    this.socket.send(JSON.stringify({id,method,params}));
    return pending.promise;
  }
  async page(url){
    const {context}=await this.call('browsingContext.create',{type:'tab'});
    await this.call('browsingContext.navigate',{context,url,wait:'complete'});
    return context;
  }
  async evaluate(context,expression){
    const reply=await this.call('script.evaluate',{target:{context},awaitPromise:true,
      expression:`Promise.resolve(${expression}).then(value=>JSON.stringify({value}))`});
    if(reply.type!=='success')throw Error('Page expression failed');
    return JSON.parse(reply.result.value).value;
  }
  closePage(context){return this.call('browsingContext.close',{context});}
  async close(){
    this.socket?.close();
    const child=this.child;
    if(child.pid && child.exitCode===null && !child.signalCode){
      const ended=once(child,'exit');
      child.kill();
      const force=setTimeout(()=>child.kill('SIGKILL'),5000);
      await ended;
      clearTimeout(force);
    }
  }
}
