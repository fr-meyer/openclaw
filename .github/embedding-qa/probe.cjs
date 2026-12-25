'use strict';
// Run via qualify.py only. The offline --self-test never invokes an app or opens a socket.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { DatabaseSync } = require('node:sqlite');
const { createHash } = require('node:crypto');
const { execFile } = require('node:child_process');
const { createServer } = require('node:http');
const { once } = require('node:events');

const model = 'text-embedding-3-small', dims = 256;
const src = '7da63bab5c626af8748907572b0b74fdd9cebb37';
const docs = [
  { path:'memory/a.md', text:'Cobalt violins rehearse beneath the concert hall balcony.', query:'orchestra' },
  { path:'memory/b.md', text:'Saffron pears ripen in the hillside orchard beside a stream.', query:'fruit' }
];
const axis = i => Array.from({length:dims}, (_,j)=>Number(i===j));
const sha = x => createHash('sha256').update(x).digest('hex');
const asJson = x => Response.json(x);
const docIndex = text => docs.findIndex(d=>text.includes(d.text));
const expected = ['upload','create','poll','download'];
const phaseErrors = { 'wrong-model': /unexpected model/i, 'wrong-width': /wrong embedding dimensions/i };
let stage = 'setup';

function transport(mode, queryIndex) {
  const calls = [];
  let rows, fault = null;
  async function handle(req) {
    try {
      const url = new URL(req.url);
      const route = req.method+' '+url.pathname+url.search;
      if (route==='POST /v1/embeddings') {
        calls.push('sync');
        assert.equal(mode,'query','synchronous document request');
        const body = await req.json();
        assert.equal(body.model,model);
        assert.equal(body.dimensions,dims);
        assert.deepEqual(body.input,[docs[queryIndex].query]);
        return asJson({object:'list',model,data:[{object:'embedding',index:0,embedding:axis(queryIndex)}]});
      }
      assert.notEqual(mode,'query');
      assert.notEqual(mode,'status');
      if (route==='POST /v1/files') {
        calls.push('upload');
        const form = await req.formData();
        assert.deepEqual(form.getAll('purpose'),['batch']);
        assert.deepEqual(form.getAll('target_model_names'),[model]);
        assert.equal(form.getAll('file').length,1);
        rows = (await form.get('file').text()).trim().split(/\r?\n/).map(x=>JSON.parse(x));
        assert.equal(rows.length,2);
        assert.equal(new Set(rows.map(r=>r.custom_id)).size,2);
        for (const r of rows) {
          assert.ok(typeof r.custom_id==='string' && r.custom_id.length);
          assert.equal(r.method,'POST');
          assert.equal(r.url,'/v1/embeddings');
          assert.equal(r.body.model,model);
          assert.equal(r.body.dimensions,dims);
          assert.equal(typeof r.body.input,'string');
        }
        assert.deepEqual(rows.map(r=>docIndex(r.body.input)).sort(),[0,1]);
        if (mode!=='index') assert.ok(rows.some(r=>r.body.input.includes('Revised synthetic paragraph')));
        return asJson({id:'in-1'});
      }
      if (route==='POST /v1/batches') {
        calls.push('create');
        const b=await req.json();
        assert.equal(b.input_file_id,'in-1');
        assert.equal(b.endpoint,'/v1/embeddings');
        assert.equal(b.completion_window,'24h');
        assert.equal(b.metadata.agent,'main');
        return asJson({id:'batch-1',model,status:'in_progress'});
      }
      if (route==='GET /v1/batches/batch-1') {
        calls.push('poll');
        return asJson({id:'batch-1',model,status:'completed',output_file_id:'out-1',
          request_counts:{total:rows.length,completed:rows.length,failed:0}});
      }
      if (route==='GET /v1/files/out-1/content') {
        calls.push('download');
        const output=rows.slice().reverse().map((r,j)=>{
          const embedding=axis(docIndex(r.body.input));
          if(j===1 && mode==='wrong-width') embedding.pop();
          const body={model:j===1 && mode==='wrong-model'?'synthetic-other':model,
            data:[{object:'embedding',index:0,embedding}],error:null};
          return JSON.stringify({custom_id:r.custom_id,error:null,
            response:{status_code:200,request_id:'fake-'+j,error:null,body}});
        });
        return new Response(output.join('\n')+'\n',{headers:{'Content-Type':'application/jsonl'}});
      }
      throw Error('unexpected request');
    } catch (e) {
      fault = e;
      return new Response('fixture rejected request',{status:400});
    }
  }
  function verify() {
    if (fault) throw fault;
    assert.deepEqual(calls,mode==='query'?['sync']:mode==='status'?[]:expected);
    return calls.slice();
  }
  return {handle,verify,calls};
}

function checkChunks(db) {
  const rows=db.prepare('SELECT id,path,source,text,model,embedding FROM memory_index_chunks ORDER BY path').all();
  assert.equal(rows.length,2);
  for(const [i,r] of rows.entries()) {
    assert.equal(r.path,docs[i].path);
    assert.equal(r.source,'memory');
    assert.ok(r.text.includes(docs[i].text) && !r.text.includes('Revised synthetic paragraph'));
    assert.equal(r.model,model);
    assert.ok(r.embedding instanceof Uint8Array);
    const b=Buffer.from(r.embedding);
    assert.equal(b.length,dims*8);
    assert.deepEqual(Array.from({length:dims},(_,j)=>b.readDoubleLE(j*8)),axis(i));
  }
  return rows.map(r=>r.id);
}

async function snapshot(dbPath,loadVec) {
  const db=new DatabaseSync(dbPath,{readOnly:true,allowExtension:true});
  try {
    const ext=await loadVec({db});
    assert.equal(ext.ok,true,'packaged sqlite-vec failed to load');
    const versions=db.prepare('SELECT sqlite_version() AS sqlite,vec_version() AS vec').get();
    assert.match(versions.vec,/^v?0\.1\.9(?:$|[-+])/);
    assert.equal(db.prepare('PRAGMA quick_check').get().quick_check,'ok');
    const metaRow=k=>db.prepare('SELECT value FROM memory_index_meta WHERE key=?').get(k)?.value;
    const raw=metaRow('memory_index_meta_v1');
    const meta=JSON.parse(raw);
    assert.equal(meta.provider,'openai');
    assert.equal(meta.model,model);
    assert.equal(meta.vectorDims,dims);
    assert.ok(meta.providerKey);
    assert.equal(metaRow('memory_vector_rebuild_v1'),'clean');
    const table=db.prepare("SELECT sql FROM sqlite_master WHERE name='memory_index_chunks_vec'").get();
    assert.match(table.sql,/USING\s+vec0\s*\([\s\S]*embedding\s+FLOAT\[256\]/i);
    const ids=checkChunks(db);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM memory_index_chunks_vec').get().n,2);
    for(let i=0;i<2;i++){
      const found=db.prepare('SELECT id,distance FROM memory_index_chunks_vec WHERE embedding MATCH ? AND k=2 ORDER BY distance')
        .all(Buffer.from(new Float32Array(axis(i)).buffer));
      assert.deepEqual(found.map(r=>r.id),[ids[i],ids[1-i]]);
      assert.ok(found[0].distance===0 && found[1].distance>0);
    }
    const fingerprint=sha(JSON.stringify([raw,
      db.prepare('SELECT id,path,hash,model,text,hex(embedding),updated_at FROM memory_index_chunks ORDER BY id').all(),
      db.prepare('SELECT path,source,hash,mtime,size FROM memory_index_sources ORDER BY path').all(),
      db.prepare('SELECT id,hex(embedding) FROM memory_index_chunks_vec ORDER BY id').all()]));
    return {...versions,fingerprint};
  } finally {db.close();}
}

function classifyIndexExit({stderr,stdout}) {
  const lines=(stderr+'\n'+stdout).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'').split('\n');
  const p=/^\s*([mM])emory index failed \(main\):\s*(.*)$/;
  const m=lines.map(l=>p.exec(l)).find(Boolean);
  const owner=!m?'unattributed':m[1]==='m'?'manager-acquisition':'index-handler';
  const classes=[
    [/unknown (?:command|option|argument)|unexpected argument|too many arguments/i,'cli-arguments'],
    [/invalid config|configuration is invalid|unrecognized key/i,'config-schema'],
    [/managed LiteLLM batches require provider/i,'managed-config'],
    [/managed LiteLLM batches require the configured proxy/i,'managed-endpoint'],
    [/managed LiteLLM (?:indexing requires the configured OpenAI|batch target or dimensions)/i,'managed-identity'],
    [/managed LiteLLM indexing requires the OpenAI batchEmbed/i,'batch-capability'],
    [/managed LiteLLM (?:indexing requires enabled|document batch unavailable)/i,'batch-unavailable'],
    [/managed LiteLLM indexing forbids synchronous/i,'inline-blocked'],
    [/unknown memory embedding provider|Memory sync unavailable: embedding provider/i,'provider-registration'],
    [/embedding credentials are not configured|no api key found|secret_surface_unavailable/i,'provider-config'],
    [/MODULE_NOT_FOUND|ERR_PACKAGE_PATH_NOT_EXPORTED|cannot find (?:module|package)/i,'packaged-module'],
    [/EROFS|read-only file system/i,'read-only-filesystem'],
    [/EACCES|EPERM|permission denied|operation not permitted/i,'permission'],
    [/ENOENT|no such file or directory/i,'missing-file'],
    [/SQLITE_BUSY|SQLITE_LOCKED|reindex lock/i,'index-lock'],
    [/sqlite[-_]vec|vec0|vector extension/i,'vector-extension'],
    [/sqlite|unable to open database|no such (?:table|column)/i,'database'],
    [/memory manager has no lifecycle owner|plugin lifecycle owner|failed to load plugin/i,'plugin-load'],
    [/invalid memory indexing worker result/i,'worker-result'],
    [/blocked by|blocked hostname|ssrf/i,'transport-policy'],
    [/ECONNREFUSED|ECONNRESET|ETIMEDOUT|fetch failed/i,'transport'],
    [/batch file upload failed/i,'batch-upload'],
    [/timed out|timeout/i,'timeout'],
  ];
  const classify=(line)=>classes.find(([pattern])=>pattern.test(line))?.[1];
  return {owner,category:(m?classify(m[2]):lines.map(classify).find(Boolean))??'unclassified'};
}

async function run() {
  assert.equal(process.argv[2],'--sealed');
  assert.equal(process.env.QUALIFY_SOURCE,src);
  assert.equal(process.platform,'linux'); assert.equal(process.arch,'x64');
  assert.notEqual(process.getuid(),0);
  assert.ok(Object.values(os.networkInterfaces()).flat().every(n=>n.internal),'network must be isolated');
  assert.equal(JSON.parse(fs.readFileSync('/app/package.json','utf8')).version,'2026.10.5');
  const root=fs.mkdtempSync('/tmp/embedding-qa-');
  const state=path.join(root,'state'), workspace=path.join(root,'workspace');
  const config=path.join(state,'openclaw.json');
  const dbPath=path.join(state,'agents/main/agent/openclaw-agent.sqlite');
  const env={PATH:'/usr/local/bin:/usr/bin:/bin',NODE_ENV:'production',HOME:root,USERPROFILE:root,
    OPENCLAW_HOME:root,OPENCLAW_CONFIG_PATH:config,OPENCLAW_STATE_DIR:state,
    OPENCLAW_NO_ONBOARD:'1',OPENCLAW_SUPPRESS_NOTES:'1',AWS_EC2_METADATA_DISABLED:'true',NO_COLOR:'1'};
  Object.assign(process.env,env);
  fs.mkdirSync(state,{mode:0o700}); fs.mkdirSync(path.join(workspace,'memory'),{recursive:true});
  for(const d of docs) fs.writeFileSync(path.join(workspace,d.path),d.text+'\n');
  assert.ok(!fs.existsSync(dbPath));
  let fixture=null, netFailure=false;
  const server=createServer(async (req,res)=>{
    try {
      assert.equal(req.socket.remoteAddress,'127.0.0.1');
      assert.equal(req.headers.host,server.address().address+':'+server.address().port);
      const data=[]; let size=0;
      for await(const part of req){size+=part.length;assert.ok(size<65536);data.push(part);}
      const input=new Request('http://127.0.0.1'+req.url,{method:req.method,
        headers:{'Content-Type':req.headers['content-type'] || 'application/json'},
        ...(data.length?{body:Buffer.concat(data)}:{})});
      const answer=await fixture.handle(input);
      res.writeHead(answer.status,{'Content-Type':answer.headers.get('content-type')});
      res.end(Buffer.from(await answer.arrayBuffer()));
    } catch {
      netFailure=true; res.writeHead(400);res.end();
    }
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const baseUrl='http://127.0.0.1:'+server.address().port+'/v1';
  const cfg={agents:{defaults:{workspace},list:[{id:'main',default:true}]},
    plugins:{entries:{openai:{enabled:true},'memory-core':{enabled:true}}},
    memory:{search:{enabled:true,provider:'openai',model,outputDimensionality:dims,
      fallback:'none',sources:['memory'],rememberAcrossConversations:false,
      store:{vector:{enabled:true}},cache:{enabled:false},
      remote:{baseUrl,apiKey:'synthetic-only',batch:{enabled:true,
        openaiLiteLLMManaged:true,openaiLiteLLMBaseUrl:baseUrl}}}}};
  fs.writeFileSync(config,JSON.stringify(cfg),{mode:0o600,flag:'wx'});
  const journal=[];
  async function cli(mode,command,args=[],i) {
    stage=mode+(i===undefined?'':'-'+i);
    fixture=transport(mode,i);
    const r=await new Promise(resolve=>execFile(process.execPath,
      ['/app/openclaw.mjs','memory',command,'--agent','main',...args],
      {env,cwd:workspace,maxBuffer:1048576,timeout:150000,killSignal:'SIGKILL'},
      (error,stdout,stderr)=>resolve({code:error?error.code:0,signal:error?.signal,stdout,stderr})));
    const entry={phase:stage,exit:r.code,requests:fixture.calls.slice()};
    if (mode==='index' && r.code!==0) entry.diagnostic=classifyIndexExit(r);
    journal.push(entry);
    console.error(JSON.stringify(entry));
    assert.ok(!netFailure && !r.signal);
    fixture.verify();
    if(phaseErrors[mode]){
      assert.equal(r.code,1);
      assert.ok(phaseErrors[mode].test(r.stdout+'\n'+r.stderr),'wrong failure reason');
    } else {
      assert.equal(r.code,0,'native CLI failed');
      if (args.includes('--json')) return JSON.parse(r.stdout);
    }
  }
  try {
    const {loadSqliteVecExtension}=await import('file:///app/dist/plugin-sdk/memory-core-host-engine-storage.js');
    assert.equal(typeof loadSqliteVecExtension,'function');
    await cli('index','index',['--force']);
    stage='native-sqlite-and-vec';
    const before=await snapshot(dbPath,loadSqliteVecExtension);
    const status=await cli('status','status',['--json']);
    assert.equal(status.length,1);
    assert.equal(status[0].agentId,'main');
    const st=status[0].status;
    assert.equal(st.backend,'builtin'); assert.equal(st.requestedProvider,'openai');
    assert.equal(st.model,model); assert.equal(st.dbPath,dbPath);
    assert.ok(!st.fallback && !st.lastSyncError && !status[0].indexError);
    assert.equal(st.vector.index.state,'complete'); assert.equal(st.vector.dims,dims);
    const matches=[];
    for(const [i,d] of docs.entries()){
      const r=await cli('query','search',['--query',d.query,'--max-results','1','--json'],i);
      assert.ok(!r.warning && !r.stale);
      assert.equal(r.results.length,1);assert.equal(r.results[0].path,d.path);
      assert.ok(r.results[0].score>0);
      matches.push(r.results[0].path);
    }
    stage='post-query';
    assert.deepEqual(await snapshot(dbPath,loadSqliteVecExtension),before);
    fs.appendFileSync(path.join(workspace,docs[0].path),'Revised synthetic paragraph.\n');
    for(const invalid of Object.keys(phaseErrors)){
      await cli(invalid,'index',['--force']);
      stage=invalid+'-preservation';
      assert.deepEqual(await snapshot(dbPath,loadSqliteVecExtension),before);
    }
    assert.ok(!netFailure);
    console.log(JSON.stringify({result:'PASS_SEALED_FIXTURE',src,node:process.version,model,dims,...before,
      documents:2,nativeKnnQueries:2,matches,journal,documentSyncRequests:0,
      rejectedReindexes:2,retainedIndex:true,externalProviderCalls:0,productionRecovery:false}));
  } finally {server.close();server.closeAllConnections();}
}

async function selfTest(){
  // Exercise the fixture alone, never substitute it for the packaged CLI.
  const fake='http://127.0.0.1:1/v1';
  const request=(p,body)=>new Request(fake+p,body===undefined?{}:{method:'POST',
    body:body instanceof FormData?body:JSON.stringify(body)});
  for(const mode of ['index','wrong-model','wrong-width']){
    const f=transport(mode),form=new FormData();
    const lines=docs.map((d,i)=>JSON.stringify({custom_id:String(i),method:'POST',url:'/v1/embeddings',
      body:{input:d.text+(mode!=='index'?' Revised synthetic paragraph.':''),model,dimensions:dims}}));
    form.set('purpose','batch');form.set('target_model_names',model);
    form.set('file',new Blob([lines.join('\n')],{type:'application/jsonl'}),'test.jsonl');
    const uploaded=await (await f.handle(request('/files',form))).json();
    const job=await (await f.handle(request('/batches',{input_file_id:uploaded.id,endpoint:'/v1/embeddings',
      completion_window:'24h',metadata:{agent:'main'}}))).json();
    const done=await (await f.handle(request('/batches/'+job.id))).json();
    const output=await (await f.handle(request('/files/'+done.output_file_id+'/content'))).text();
    const rows=output.trim().split('\n').map(x=>JSON.parse(x));
    f.verify();
    assert.deepEqual(rows.map(r=>r.custom_id),['1','0']);
    assert.deepEqual(rows[0].response.body.data[0].embedding,axis(1));
    assert.equal(rows[1].response.body.model===model,mode!=='wrong-model');
    assert.equal(rows[1].response.body.data[0].embedding.length,mode==='wrong-width'?255:256);
  }
  for(const [i,d] of docs.entries()){
    assert.ok(!docs.some(x=>x.text.toLowerCase().includes(d.query)));
    const q=transport('query',i);
    const got=await (await q.handle(request('/embeddings',{input:[d.query],model,dimensions:dims}))).json();
    assert.deepEqual(got.data[0].embedding,axis(i));q.verify();
  }
  const bad=transport('index');
  assert.equal((await bad.handle(request('/embeddings',{}))).status,400);
  assert.throws(()=>bad.verify(),/synchronous document/);
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'oc-qa-self-'));
  const file=path.join(root,'fixture.sqlite');
  try {
    const db=new DatabaseSync(file);
    db.exec('CREATE TABLE memory_index_chunks(id TEXT,path TEXT,source TEXT,model TEXT,text TEXT,embedding BLOB) STRICT');
    for(const [i,d] of docs.entries())db.prepare('INSERT INTO memory_index_chunks VALUES(?,?,?,?,?,?)')
      .run(String(i),d.path,'memory',model,d.text,Buffer.from(new Float64Array(axis(i)).buffer));
    db.close();
    const reopened=new DatabaseSync(file);
    assert.deepEqual(checkChunks(reopened),['0','1']);
    const sqlite=reopened.prepare('SELECT sqlite_version() AS v').get().v;
    reopened.exec('UPDATE memory_index_chunks SET embedding=zeroblob(2048)');
    assert.throws(()=>checkChunks(reopened),{name:'AssertionError'});
    reopened.close();
    console.log(JSON.stringify({result:'FIXTURE_ONLY',node:process.version,sqlite,
      fileBackedReopen:true,rejectedCorruptVector:true,syntheticBatchShapes:3,queryShapes:2,
      blockedInlineDocument:true,socketsOpened:0,appRun:false,sqliteVecRun:false}));
  } finally {fs.rmSync(root,{recursive:true,force:true});}
}
(process.argv[2]==='--self-test'?selfTest():run()).catch(e=>{
  console.error(JSON.stringify({result:'FAIL',phase:stage,type:e.name,code:e.code,
    location:e.stack?.split('\n').find(x=>x.includes('[stdin]')||x.includes('probe.cjs'))?.trim()}));
  process.exitCode=1;
});
