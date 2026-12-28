import assert from 'node:assert/strict';
import test from 'node:test';
import {allowed, routePermissions} from '../src/lib/access.ts';
import {copyAdvisory} from '../src/lib/advisory.ts';

test('my assignments are independent of global read and assignment permissions',()=>{
  const user={id:'a',username:'analyst',must_change_password:false,is_superadmin:false,permissions:['scan.view','scan.manage','cves.assign']};
  assert.equal(allowed(user,routePermissions('/cves')),false);
  assert.equal(allowed(user,routePermissions('/cves/mine')),true);
  assert.equal(allowed(null,routePermissions('/cves/mine')),false);
  assert.equal(allowed({...user,permissions:['cves.view']},routePermissions('/cves')),true);
});

test('copy uses recipient-only HTML and plain text with a text fallback',async()=>{
  const draft={title:'Internal',preview:'Reminder',subject:'Subject',revision:'abc',warnings:[],
    html:'<p>Hi Team,</p><table></table>',plain:'Hi Team,\n\nField | Details'};
  let text='',content:Record<string,Blob>={};
  class Item {
    constructor(parts:Record<string,Blob>){content=parts}
  }
  const clipboard={write:async()=>{},writeText:async(value:string)=>{text=value}};
  Object.defineProperty(navigator,'clipboard',{value:clipboard,configurable:true});
  Object.defineProperty(globalThis,'ClipboardItem',{value:Item,configurable:true});
  try {
    assert.match(await copyAdvisory(draft,false),/formatting/);
    assert.equal(await content['text/html'].text(),draft.html);
    assert.equal(await content['text/plain'].text(),draft.plain);
    clipboard.write=async()=>{throw new Error('unsupported format')};
    assert.match(await copyAdvisory(draft,false),/plain text/);
    assert.equal(text,draft.plain);
    await copyAdvisory(draft,true);
    assert.equal(text,draft.subject);
  } finally {
    Reflect.deleteProperty(navigator,'clipboard');
    Reflect.deleteProperty(globalThis,'ClipboardItem');
  }
});
