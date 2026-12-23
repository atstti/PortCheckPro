'use strict';
const $ = id => document.getElementById(id);
const headers = {'X-Session':document.querySelector('meta[name=session]').content};
const mode = () => document.querySelector('input[name=mode]:checked').value;
let timer, connected = true;
function layout(){
  $('remote').hidden = mode() === 'self';
  $('local').hidden = mode() !== 'self';
  $('keyrow').hidden = $('proto').value === 'TCP';
  $('start').textContent = mode() === 'self' ? '動作確認を開始' : '診断を開始';
  $('error').textContent = '';
}
async function api(path, body){
  const options = body ? {method:'POST',body:JSON.stringify(body),headers} : {headers};
  const response = await fetch(path,options);
  if(!response.ok) throw Error((await response.json()).error || 'アプリを再起動してください。');
  return response;
}
function busy(value){
  $('controls').disabled = value;
  $('start').disabled = value;
  $('start').hidden = value;
  $('stop').hidden = !value;
  $('save').disabled = value || !$('rows').children.length;
}
function fail(e){$('error').textContent = e.message || '通信エラー';}
async function refresh(){
  clearTimeout(timer);
  try{
    const s = await (await api('/state')).json();
    const running = s.phase === 'running';
    $('rows').replaceChildren();
    for(const r of s.results){
      const row = document.createElement('tr');
      for(const value of [r.protocol,r.port,r.status,r.rtt ?? '—',r.detail]){
        const col = document.createElement('td');
        col.textContent = value;
        row.append(col);
      }
      row.children[2].dataset.result = r.status;
      $('rows').append(row);
    }
    $('output').hidden = !s.results.length;
    $('progress').hidden = !running;
    $('progress').max = s.total || 1;
    $('progress').value = s.results.length;
    if(s.phase !== 'idle'){
      const source = s.mode === 'self' ? 'PC内のみ・回線は未検査' : s.host;
      const status = {done:'完了',running:'診断中',stopped:'停止',error:'実行エラー'}[s.phase];
      const passed = s.results.filter(r => r.status === '成功').length;
      $('status').textContent = [source,status,'測定 '+s.results.length+' / '+s.total+' 件','成功 '+passed+' 件',s.stamp].join('　');
    }
    busy(running);
    if(running && connected) timer = setTimeout(refresh,250);
  }catch(e){busy(false);fail(e);}
}
$('controls').onchange = layout;
$('test').onsubmit = async e => {
  e.preventDefault();
  $('error').textContent = '';
  const proto = $('proto').value;
  const args = mode() === 'self' ? {mode:'self'} : {mode:'remote',host:$('host').value,ports:$('ports').value,proto,key:proto==='TCP'?'':$('key').value};
  busy(true);
  try{await api('/start',args);await refresh();}catch(err){busy(false);fail(err);}
};
$('stop').onclick = async () => {try{await api('/stop',{});}catch(e){fail(e);}};
$('save').onclick = async () => {
  try{
    const a = document.createElement('a');
    a.href = URL.createObjectURL(await (await api('/csv')).blob());
    a.download = 'PortCheck-'+Date.now()+'.csv';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  }catch(e){fail(e);}
};
$('quit').onclick = async () => {
  try{
    await api('/quit',{});
    connected = false;
    clearTimeout(timer);
    document.querySelector('main').textContent = 'アプリを終了しました。このタブを閉じてください。';
    $('quit').disabled = true;
  }catch(e){fail(e);}
};
layout();
refresh();
