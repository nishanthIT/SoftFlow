export type Advisory = {
  title:string; subject:string; preview:string; html:string; plain:string; warnings:string[]; revision:string;
};

async function copyPlain(value:string){
  try {
    await navigator.clipboard.writeText(value);
    return;
  } catch {
    // The Clipboard API may be unavailable on a LAN HTTP origin. A modal dialog
    // makes the rest of the page inert, so put the temporary selection inside it.
    const current=document.activeElement;
    const input=document.createElement('textarea');
    input.value=value;
    input.style.cssText='position:fixed;top:0;left:0;opacity:0';
    (current?.closest('dialog')||document.body).append(input);
    try {
      input.select();
      if(!document.execCommand('copy'))throw new Error();
    } catch {
      throw new Error('Copy failed. Allow clipboard access in your browser and try again.');
    } finally {
      input.remove();
      if(current instanceof HTMLElement)current.focus({preventScroll:true});
    }
  }
}

export async function copyAdvisory(draft:Advisory,subjectOnly:boolean){
  if(subjectOnly){
    await copyPlain(draft.subject);
    return 'Subject copied.';
  }
  if(typeof ClipboardItem!=='undefined'&&navigator.clipboard?.write){
    try {
      await navigator.clipboard.write([new ClipboardItem({
        'text/html':new Blob([draft.html],{type:'text/html'}),
        'text/plain':new Blob([draft.plain],{type:'text/plain'}),
      })]);
      return 'Email copied with formatting.';
    } catch {
      // Some browsers support text but reject a rich ClipboardItem.
    }
  }
  await copyPlain(draft.plain);
  return 'Email copied as plain text.';
}

export async function downloadAdvisory(path:string){
  const response=await fetch(path,{cache:'no-store'});
  if(!response.ok){
    const error=await response.json().catch(()=>null);
    throw Object.assign(new Error(error?.detail||'Download failed. Please try again.'),{status:response.status});
  }
  const name=response.headers.get('content-disposition')?.match(/filename="([^"]+)"/)?.[1];
  if(!name)throw new Error('Could not download the advisory. Check your session and try again.');
  const url=URL.createObjectURL(await response.blob());
  const link=document.createElement('a');
  link.href=url;
  link.download=name;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  return 'Download started.';
}
