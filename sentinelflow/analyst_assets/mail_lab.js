const byId=id=>document.getElementById(id);
const escapeText=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let campaign,selectedRecipient,nextOffset=null,loadVersion=0,actionBusy=false;
async function api(path,body){
  const response=await fetch('/api/v1/lab/campaigns'+path,{method:body?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
  const data=await response.json();
  if(!response.ok)throw Error(typeof data.detail==='string'?data.detail:'请检查主题、正文及收件人，名称不能重复。');
  return data;
}
function showPane(pane){
  byId('compose-pane').hidden=pane!=='create';byId('tracking-pane').hidden=pane!=='tracking';
  ['create','tracking'].forEach(name=>byId('tab-'+name).setAttribute('aria-pressed',String(name===pane)));
  location.hash=pane;
}
byId('tab-create').onclick=()=>showPane('create');byId('tab-tracking').onclick=()=>showPane('tracking');
window.addEventListener('hashchange',()=>showPane(location.hash==='#create'?'create':'tracking'));
function recipients(){return byId('mail-recipients').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);}
byId('compose-form').oninput=()=>{
  byId('preview-title').textContent=byId('mail-subject').value||'邮件主题';
  byId('preview-content').textContent=byId('mail-body').value||'输入正文后在这里预览。';
  byId('preview-recipients').textContent=recipients().length?'收件人：'+recipients().join('、'):'尚未选择收件人';
  byId('compose-error').textContent='';
};
byId('compose-form').onsubmit=async event=>{
  event.preventDefault();const button=event.currentTarget.querySelector('button');
  const names=recipients();const subject=byId('mail-subject').value.trim(),body=byId('mail-body').value.trim();
  if(!subject||!body||!names.length||names.length>20||names.some(x=>x.length>50)||new Set(names).size!==names.length){byId('compose-error').textContent='请填写主题与正文，并输入 1–20 位不重复的模拟收件人。';return;}
  button.disabled=true;
  try{const result=await api('',{subject,body,recipients:names});await loadCampaigns(result.id);showPane('tracking');byId('mail-status').textContent='已创建 '+names.length+' 封本地模拟邮件。';}
  catch(error){byId('compose-error').textContent=error.message;}
  finally{button.disabled=false;}
};
async function loadCampaigns(preferred,append=false){
  byId('refresh-campaigns').disabled=true;byId('more-campaigns').disabled=true;
  try{
    const data=await api('?offset='+(append?nextOffset||0:0));
    const select=byId('campaign-select');if(!append)select.replaceChildren();
    for(const item of data.items){const option=new Option(item.subject+' / '+item.recipient_count+' 位 / '+new Date(item.created_at).toLocaleString('zh-CN'),item.id);select.add(option);}
    nextOffset=data.next_offset;byId('more-campaigns').hidden=nextOffset===null;
    if(!select.options.length){select.add(new Option('暂无演练活动',''));byId('campaign-content').hidden=true;byId('tracking-status').textContent='还没有邮件演练。点击“创建邮件”开始。';return;}
    if(preferred&&[...select.options].some(o=>o.value===preferred))select.value=preferred;
    await loadCampaign(select.value);
  }catch(error){byId('tracking-status').textContent=error.message;}
  finally{byId('refresh-campaigns').disabled=false;byId('more-campaigns').disabled=false;}
}
async function loadCampaign(id){
  const version=++loadVersion;byId('campaign-content').hidden=true;byId('tracking-status').textContent='正在读取记录…';
  try{const result=await api('/'+encodeURIComponent(id));if(version!==loadVersion)return;campaign=result;selectedRecipient=result.composition.recipients[0].id;render();byId('tracking-status').textContent='每封邮件的事件独立记录。';byId('campaign-content').hidden=false;}
  catch(error){if(version===loadVersion)byId('tracking-status').textContent=error.message;}
}
byId('campaign-select').onchange=event=>loadCampaign(event.target.value);
byId('refresh-campaigns').onclick=()=>loadCampaigns(campaign?.id);
byId('more-campaigns').onclick=()=>loadCampaigns(campaign?.id,true);
function render(){
  const c=campaign,stats=c.statistics;
  byId('mail-metrics').innerHTML=[['模拟邮件',stats.submitted],['访问过的邮件',stats.training_views],['已举报邮件',stats.reports]].map(([label,value])=>`<div><span>${label}</span><strong>${value}</strong></div>`).join('');
  byId('recipient-list').innerHTML=c.composition.recipients.map(r=>`<button class="recipient-choice secondary" data-recipient="${r.id}" aria-pressed="${selectedRecipient===r.id}">${escapeText(r.name)}</button>`).join('');
  const recipient=c.composition.recipients.find(r=>r.id===selectedRecipient);
  const events=c.events.filter(e=>e.recipient?.recipient_id===selectedRecipient);
  const labels={'email.submitted':'模拟邮件已建立','link.accessed':'模拟链接访问','recipient.reported':'模拟参与者举报'};
  const viewed=events.some(e=>e.event_type==='link.accessed'),reported=events.some(e=>e.event_type==='recipient.reported');
  byId('mail-detail').innerHTML=`<h3>${escapeText(c.composition.subject)}</h3><p>收件人 ${escapeText(recipient.name)}</p><div class="mail-body">${escapeText(c.composition.body)}</div><div class="mail-actions"><button data-action="view" ${viewed||actionBusy?'disabled':''}>${viewed?'已记录访问':'模拟链接访问'}</button><button class="secondary" data-action="report" ${reported||actionBusy?'disabled':''}>${reported?'已举报':'模拟举报'}</button></div><h3>事件时间线</h3><ol class="event-timeline">${events.map(e=>`<li><strong>${labels[e.event_type]||escapeText(e.event_type)}</strong><p>${escapeText(new Date(e.occurred_at).toLocaleString('zh-CN'))}</p><p>${e.event_type==='link.accessed'?'访问者类型待确认，不代表已确认人工点击。':e.event_type==='email.submitted'?'已建立本地记录，不代表邮件服务器送达。':'本地模拟反馈。'}</p><details><summary>事件标识与来源</summary><p>${escapeText(e.event_id)}</p><p>邮件 ${escapeText(e.message.message_id)}</p><p>来源 ${escapeText(e.source.source_id)}</p></details></li>`).join('')}</ol>`;
  const investigate=document.createElement('button');investigate.className='secondary';investigate.dataset.action='investigation';investigate.disabled=actionBusy;investigate.textContent='调查并提交审核';
  byId('mail-detail').querySelector('.mail-actions').append(investigate);
  const hint=document.createElement('p');hint.className='help';hint.textContent='仅调查当前收件人的已有记录。进入调查页后，在“核实与复核”中填写审核材料；缺失证据会保留为待核实。';
  byId('mail-detail').querySelector('.mail-actions').after(hint);
}
byId('recipient-list').onclick=event=>{const button=event.target.closest('[data-recipient]');if(button){selectedRecipient=button.dataset.recipient;render();}};
byId('mail-detail').onclick=async event=>{
  const action=event.target.dataset.action;if(!action||actionBusy)return;
  const id=campaign.id,recipient=selectedRecipient;actionBusy=true;render();
  try{
    if(action==='investigation'){
      byId('mail-status').textContent='正在核验已有邮件记录并生成调查快照…';
      const result=await api('/'+id+'/recipients/'+recipient+'/investigation',{});
      location.assign(result.url);return;
    }
    await api('/'+id+'/recipients/'+recipient+'/'+action,{});const fresh=await api('/'+id);if(campaign.id===id){campaign=fresh;render();}byId('mail-status').textContent='操作已保存到数据库。';
  }
  catch(error){byId('mail-status').textContent=error.message;}
  finally{actionBusy=false;if(campaign)render();}
};
showPane(location.hash==='#create'?'create':'tracking');loadCampaigns(new URLSearchParams(location.search).get('campaign'));
