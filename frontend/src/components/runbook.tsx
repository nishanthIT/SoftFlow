'use client';

import {useEffect, useRef, useState} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {ArrowDown, ArrowUp, Check, Copy, ExternalLink, Pencil, Plus, Search, X} from 'lucide-react';
import {api, send} from '@/lib/api';
import {useAuth} from './auth';
import {ErrorBox, Empty, Loading} from './common';
import {Button} from './ui/button';

const kinds=['Open tool','Request access','Reference ticket','Open document','Email'];
type Link={kind:string;label:string;url:string};
type Content={title:string;purpose:string;steps:string;links:Link[];paths:string[];tracked:boolean;review:string};
type Block=Content & {id:string;position:number;version:number;received:boolean};
type Book={items:Block[];received:number;total:number};
const empty:Content={title:'',purpose:'',steps:'',links:[],paths:[],tracked:true,review:''};

function content({title,purpose,steps,links,paths,tracked,review}:Content){
  return {title,purpose,steps,links,paths,tracked,review};
}
function save({block,position,fields}:{block?:Block;position:number;fields:Content}){
  return send('/api/runbook'+(block?'/'+block.id:''),block?'PUT':'POST',{position,content:fields,version:block?.version});
}

function Editor({block,length,close}:{block?:Block;length:number;close:()=>void}){
  const ref=useRef<HTMLDialogElement>(null),client=useQueryClient();
  useEffect(()=>{const dialog=ref.current!;dialog.showModal();return ()=>dialog.close()},[]);
  const [fields,update]=useState<Content>(block?content(block):empty);
  const [position,setPosition]=useState(block?.position??length+1);
  const edit=useMutation({mutationFn:save,onSuccess:async()=>{
    await client.invalidateQueries({queryKey:['runbook']});close();
  },onError:()=>client.invalidateQueries({queryKey:['runbook']})});
  function changeLink(index:number,changes:Partial<Link>){
    update({...fields,links:fields.links.map((l,i)=>i===index?{...l,...changes}:l)});
  }
  return <dialog ref={ref} aria-label="Runbook editor" onCancel={close} className="book-editor">
    <form className="platform-form" onSubmit={e=>{
      e.preventDefault();edit.mutate({block,position,fields:{...fields,paths:fields.paths.map(p=>p.trim()).filter(Boolean)}});
    }}>
      <div className="book-row"><h2>{block?'Edit block':'Add block'}</h2>
        <Button type="button" size="sm" variant="ghost" onClick={close} aria-label="Close editor"><X size={17}/></Button></div>
      <label>Position<select value={position} onChange={e=>setPosition(Number(e.target.value))}>
        {Array.from({length:length+(block?0:1)},(_,i)=><option key={i}>{i+1}</option>)}
      </select></label>
      <label>Title<input required maxLength={160} value={fields.title} onChange={e=>update({...fields,title:e.target.value})}/></label>
      <label>Purpose<textarea required maxLength={2000} value={fields.purpose} onChange={e=>update({...fields,purpose:e.target.value})}/></label>
      <label>Instructions, groups and approvers<textarea required rows={5} maxLength={8000} value={fields.steps} onChange={e=>update({...fields,steps:e.target.value})}/></label>
      <label className="checkbox-label"><input type="checkbox" checked={fields.tracked}
        onChange={e=>update({...fields,tracked:e.target.checked})}/>Track access for each joiner</label>
      <div className="book-row"><strong>Links</strong><Button type="button" variant="outline" size="sm" onClick={()=>
        update({...fields,links:[...fields.links,{kind:kinds[0],url:'',label:''}]})}><Plus size={14}/>Add link</Button></div>
      {fields.links.map((link,i)=><fieldset key={i}>
        <select aria-label={'Link type '+(i+1)} value={link.kind} onChange={e=>changeLink(i,{kind:e.target.value})}>
          {kinds.map(k=><option key={k}>{k}</option>)}</select>
        <input aria-label={'Link label '+(i+1)} required maxLength={240} placeholder="Name or ticket ID" value={link.label} onChange={e=>changeLink(i,{label:e.target.value})}/>
        <Button type="button" size="sm" variant="ghost" aria-label={'Remove link '+(i+1)}
          onClick={()=>update({...fields,links:fields.links.filter((_,j)=>i!==j)})}><X size={15}/></Button>
        <input type="url" aria-label={'Destination '+(i+1)} required pattern="https://.+|mailto:.+@.+" maxLength={4096}
          placeholder="https://… or mailto:…" value={link.url} onChange={e=>changeLink(i,{url:e.target.value})}/>
      </fieldset>)}
      <label>Network or document paths, one per line<textarea value={fields.paths.join('\n')} onChange={e=>update({...fields,paths:e.target.value.split('\n')})}/></label>
      <label>Super Admin review note<input value={fields.review} maxLength={1000} onChange={e=>update({...fields,review:e.target.value})}/></label>
      <ErrorBox error={edit.error}/>
      <div className="book-row"><Button type="button" variant="ghost" onClick={close}>Cancel</Button>
        <Button disabled={edit.isPending}>{edit.isPending?'Saving…':'Save block'}</Button></div>
    </form>
  </dialog>;
}

function Path({value}:{value:string}){
  const [copied,setCopied]=useState(false);
  const ref=useRef<HTMLElement>(null);
  async function copy(){
    try{await navigator.clipboard.writeText(value)}
    catch{
      const selection=window.getSelection();
      selection?.selectAllChildren(ref.current!);
      if(!document.execCommand('copy'))return;
    }
    setCopied(true);setTimeout(()=>setCopied(false),2000);
  }
  return <div className="book-path"><code ref={ref}>{value}</code>
    <Button size="sm" variant="ghost" onClick={copy}>{copied?<Check size={14}/>:<Copy size={14}/>}{copied?'Copied':'Copy path'}</Button>
  </div>;
}

export function Runbook(){
  const {user}=useAuth(), client=useQueryClient();
  const [pending,setPending]=useState<{id:string;received:boolean}|null>(null);
  const [editor,setEditor]=useState<{block?:Block}|null>(null);
  const [filter,setFilter]=useState(''),[category,setCategory]=useState('all');
  const book=useQuery({queryKey:['runbook',user?.id],queryFn:()=>api<Book>('/api/runbook')});
  const refresh=()=>client.invalidateQueries({queryKey:['runbook']});
  const move=useMutation({mutationFn:save,onSettled:refresh});
  const confirm=useMutation({mutationFn:(b:Block)=>send('/api/runbook/'+b.id+'/access','PUT',{received:!b.received}),
    onSettled:async()=>{try{await refresh()}finally{setPending(null)}}});
  const data=book.data;
  if(book.isPending)return <Loading/>;
  if(!data)return <ErrorBox error={book.error}/>;
  const visible=data.items.filter(b=>{
    const matches=category==='all'||(category==='pending'&&b.tracked&&!b.received)||(category==='reference'&&!b.tracked)||(category==='review'&&b.review);
    return matches&&[b.title,b.purpose,b.steps,...b.paths,...b.links.map(l=>l.label)].join(' ').toLowerCase().includes(filter.toLowerCase().trim());
  });
  return <div className="runbook">
    <div className="page-heading"><div><div className="eyebrow">VULNERABILITY MANAGEMENT</div>
      <h1>New Joiner Runbook</h1><p>Follow each request procedure, then confirm when you have access.</p></div>
      {user?.is_superadmin&&<Button onClick={()=>setEditor({})}><Plus size={16}/>Add block</Button>}
    </div>
    <section className="panel book-progress">
      <div className="book-row"><h2>{data.received} of {data.total} access items received</h2><span>Your progress</span></div>
      <progress aria-label="Access received" value={data.received} max={data.total||1}/>
      <p>Checking a box only records your confirmation. Company links still need verification after sign-in.</p>
    </section>
    <div className="book-tools">
      <label className="search-field"><Search size={15}/><input placeholder="Find a tool, group or ticket" aria-label="Search runbook" value={filter} onChange={e=>setFilter(e.target.value)}/></label>
      <select className="platform-search" aria-label="Show blocks" value={category} onChange={e=>setCategory(e.target.value)}>
        <option value="all">All sections ({data.items.length})</option><option value="pending">Access pending</option>
        <option value="reference">References</option><option value="review">Super Admin review</option>
      </select>
    </div>
    <ErrorBox error={book.error??confirm.error??move.error}/>
    {!visible.length&&<Empty title="No matching sections" description="Try a different search or show all sections."/>}
    {visible.map(b=><article id={b.id} key={b.id} className="panel book-block">
      <div className="book-row">
        <h2><span>{String(b.position).padStart(2,'0')}</span>{b.title}</h2>
        {b.tracked?<label className={'book-access'+(b.received?' received':'')}>
          <input type="checkbox" aria-label={b.title+' access received'} checked={pending?.id===b.id?pending.received:b.received} disabled={!!pending}
            onChange={e=>{setPending({id:b.id,received:e.target.checked});confirm.mutate(b)}}/>
          {pending?.id===b.id?'Saving…':b.received?'Access received':'Access pending'}</label>:<small>Reference only</small>}
      </div>
      <p>{b.purpose}</p>
      <div className="book-steps">{b.steps}</div>
      {b.paths.map((path,i)=><Path value={path} key={i}/>)}
      {b.links.length>0&&<div className="book-links">{b.links.map((l,i)=><a key={i} href={l.url} target="_blank" rel="noopener noreferrer">
        <span>{l.kind} <ExternalLink size={12}/></span>{l.label}</a>)}</div>}
      {b.review&&<p className="book-review"><strong>Super Admin review</strong> · {b.review}</p>}
      {user?.is_superadmin&&<div className="book-controls">
        <Button size="sm" variant="ghost" onClick={()=>setEditor({block:b})}><Pencil size={13}/>Edit block</Button>
        {([-1,1]).map(delta=><Button key={delta} size="sm" variant="ghost" aria-label={'Move '+b.title+(delta<0?' up':' down')}
          disabled={move.isPending||b.position+delta<1||b.position+delta>data.items.length}
          onClick={()=>move.mutate({block:b,fields:content(b),position:b.position+delta})}>
          {delta<0?<ArrowUp size={15}/>:<ArrowDown size={15}/>}</Button>)}
      </div>}
    </article>)}
    {editor&&<Editor block={editor.block} length={data.items.length} close={()=>setEditor(null)}/>}
  </div>;
}
