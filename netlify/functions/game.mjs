import {getStore} from '@netlify/blobs';
import {randomBytes,scryptSync,timingSafeEqual,createHash} from 'node:crypto';
export const config={path:'/api/game'};

const OWNER_ID='580169',COOWNER_ID='454914';
const hex=n=>randomBytes(n).toString('hex');
const sha=s=>createHash('sha256').update(s).digest('hex');
const same=(a,b)=>timingSafeEqual(Buffer.from(sha(a)),Buffer.from(sha(b)));
const fail=(status,msg)=>{throw Object.assign(Error(msg),{status})};
const empty=()=>({users:{},sessions:{},bans:{ips:[],devs:[]},tries:{},helper:''});

function run(db,body,who,cookies){
 const {action}=body,{ip,dev}=who;
 let u=db.users[db.sessions[who.token]];
 if(u?.id!==OWNER_ID&&(db.bans.ips.includes(ip)||db.bans.devs.includes(dev)))fail(403,'Você foi banido.');
 const seen=x=>{x.ips=[...new Set([...x.ips,ip])].slice(-10);x.devs=[...new Set([...x.devs,dev])].slice(-10);x.seen=Date.now()};
 const start=x=>{const t=hex(32);db.sessions[sha(t)]=x.id;cookies.push(['sid',t,31536000]);seen(x);u=x};
 const boss=()=>!!u.owner&&(u.id===OWNER_ID||u.id===COOWNER_ID);
 const role=()=>boss()?'owner':db.helper===u.id?'vega':'';
 const view=x=>({id:x.id,name:x.name,tag:x.tag,skin:x.skin,best:x.best});
 const reply=(list)=>({me:view(u),role:role(),...(list&&role()?{vega:db.helper,list:Object.values(db.users).map(x=>({...view(x),online:Date.now()-x.seen<120000}))}:{})});

 if(action==='register'||action==='signin'){
  const t=db.tries[ip];
  if(t&&t.n>=10&&Date.now()-t.at<900000)fail(429,'Muitas tentativas. Espere 15 minutos.');
  const name=String(body.name||'').trim(),pass=String(body.pass||'');
  if(!/^[\p{L}\p{N}_ ]{3,16}$/u.test(name))fail(400,'Nome: 3 a 16 letras ou números.');
  if(pass.length<6||pass.length>64)fail(400,'Senha: de 6 a 64 caracteres.');
  const found=Object.values(db.users).find(x=>x.name.toLowerCase()===name.toLowerCase());
  if(action==='register'){
   if(found)fail(409,'Esse nome já existe.');
   let id;do id=String(100000+randomBytes(4).readUInt32BE()%900000);while(db.users[id]);
   const salt=hex(16);
   db.users[id]={id,name,salt,hash:scryptSync(pass,salt,32).toString('hex'),tag:'',skin:0,best:0,ips:[],devs:[],seen:0};
   start(db.users[id]);
  }else{
   if(!found||!same(scryptSync(pass,found.salt,32).toString('hex'),found.hash)){
    db.tries[ip]={n:t&&Date.now()-t.at<900000?t.n+1:1,at:Date.now()};
    return {error:'Nome ou senha errados.',status:401};
   }
   start(found);
  }
  return reply();
 }
 if(!u)fail(401,'Entre na sua conta.');
 seen(u);
 if(action==='current')return reply();
 if(action==='skin'){u.skin=Math.min(7,Math.max(0,Math.trunc(body.skin)||0));return reply()}
 if(action==='best'){u.best=Math.max(u.best,Math.min(1e6,Math.trunc(body.best)||0));return reply()}
 if(action==='rename'){
  const n=String(body.name||'').trim();
  if(!/^[\p{L}\p{N}_ ]{3,16}$/u.test(n))fail(400,'Nome: 3 a 16 letras ou números.');
  if(Object.values(db.users).some(x=>x!==u&&x.name.toLowerCase()===n.toLowerCase()))fail(409,'Esse nome já existe.');
  u.name=n;return reply();
 }
 if(action==='login'){
  if(u.id!==OWNER_ID&&u.id!==COOWNER_ID)fail(403,'Essa conta não pode usar o admin.');
  const t=db.tries[ip];
  if(t&&t.n>=10&&Date.now()-t.at<900000)fail(429,'Muitas tentativas. Espere 15 minutos.');
  const key=process.env.ADMIN_KEY;
  if(!key||!same(String(body.key||''),key)){
   db.tries[ip]={n:t&&Date.now()-t.at<900000?t.n+1:1,at:Date.now()};
   return {error:'Chave errada.',status:401};
  }
  u.owner=true;return reply(true);
 }
 if(!['list','tag','ban','grant','logout'].includes(action))fail(501,'Salas online ainda em construção.');
 if(!role())fail(403,'Sem permissão.');
 const x=db.users[body.id];
 if(action==='tag'){
  if(!x||!['','red','goat','pro','rgb'].includes(body.tag))fail(400,'Escolha um jogador.');
  if(x.id===OWNER_ID&&u.id!==OWNER_ID)fail(403,'Não dá para mudar a tag do dono.');
  if(!boss()&&(x.id===COOWNER_ID||body.tag==='rgb'))fail(403,'Só o dono.');
  x.tag=body.tag;
 }
 if(action==='ban'){
  if(!x||x===u||x.id===OWNER_ID||(x.id===COOWNER_ID&&u.id!==OWNER_ID))fail(400,'Não dá para banir essa conta.');
  const o=db.users[OWNER_ID];
  db.bans.ips.push(...x.ips.filter(i=>!o?.ips.includes(i)));db.bans.devs.push(...x.devs.filter(d=>!o?.devs.includes(d)));
  delete db.users[x.id];
  for(const [k,v] of Object.entries(db.sessions))if(v===x.id)delete db.sessions[k];
 }
 if(action==='grant'){if(u.id!==OWNER_ID||!u.owner)fail(403,'Só o dono.');db.helper=db.users[body.id]?body.id:''}
 if(action==='logout'){u.owner=false;return reply()}
 return reply(true);
}

export default async (req,context)=>{
 const cookies=[];
 const send=(data,status=200)=>{
  const h=new Headers({'Content-Type':'application/json','Cache-Control':'no-store'});
  for(const [k,v,age] of cookies)h.append('Set-Cookie',`${k}=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Strict`);
  return new Response(JSON.stringify(data),{status,headers:h});
 };
 try{
  if(req.method!=='POST'||!req.headers.get('x-tumble'))fail(405,'Pedido inválido.');
  const body=await req.json();
  const jar=Object.fromEntries((req.headers.get('cookie')||'').split('; ').map(c=>c.split('=')));
  const dev=jar.dev||hex(16);
  if(!jar.dev)cookies.push(['dev',dev,63072000]);
  const who={ip:context.ip,dev,token:jar.sid?sha(jar.sid):''};
  const store=getStore({name:'tumble-v2',consistency:'strong'});
  const base=cookies.length;
  for(let i=0;i<5;i++){
   cookies.length=base;
   const old=await store.getWithMetadata('db',{type:'json'});
   const db=old?.data||empty();
   const out=run(db,body,who,cookies);
   const w=await store.setJSON('db',db,old?{onlyIfMatch:old.etag}:{onlyIfNew:true});
   if(w.modified)return send(out,out.status||200);
  }
  fail(503,'Servidor ocupado. Tente de novo.');
 }catch(e){return send({error:e.status?e.message:'Erro no servidor.'},e.status||500)}
};
