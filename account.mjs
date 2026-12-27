import {getStore} from '@netlify/blobs'
import {scrypt,randomBytes,timingSafeEqual,createHash} from 'node:crypto'
import {promisify} from 'node:util'
const random=()=>randomBytes(32).toString('hex')
const digest=s=>createHash('sha256').update(s).digest('hex')
const hash=(p,s)=>promisify(scrypt)(p,s,64,{N:131072,r:8,p:1,maxmem:256*1024*1024})
const ttl=2592000
const cookie=t=>'__Host-bya='+t+'; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age='+(t?ttl:0)
function reply(body,status=200,c){
 const headers={'Cache-Control':'private, no-store'}
 if(c!==undefined)headers['Set-Cookie']=cookie(c)
 return Response.json(body,{status,headers})
}
export default async function handler(req,context){
 try{
 if(req.method!=='POST'||req.headers.get('origin')!==new URL(req.url).origin||req.headers.get('content-type')!=='application/json')return reply({},403)
 const store=getStore({name:'bya-accounts',consistency:'strong'})
 const raw=await req.text()
 if(Buffer.byteLength(raw)>2500000)return reply({error:'Список слишком большой'},413)
 const {action,nick,password,state,version}=JSON.parse(raw)
 const token=req.headers.get('cookie')?.match(/(?:^|; *)__Host-bya=([a-f0-9]{64})(?:;|$)/)?.[1]
 const session=token?'s/'+digest(token):null
 if(action==='logout'){if(session)await store.delete(session);return reply({},200,'')}
 const result=u=>({nick:u.nick,state:u.state,version:u.version})
 if(['login','register'].includes(action)){
 if(typeof nick!=='string'||!/^[а-яёa-z0-9_-]{3,24}$/iu.test(nick)||typeof password!=='string'||password.length<10||password.length>128)return reply({error:'Проверьте ник и длину пароля'},400)
 const id='u/'+digest(nick.toLowerCase())
 const rate='limit/'+digest(context.ip||'unknown')
 const last=await store.getWithMetadata(rate,{type:'json'})
 const active=last?.data.until>Date.now()
 if(active&&last.data.count>=12)return reply({error:'Повторите через несколько минут'},429)
 const lock=await store.setJSON(rate,{until:active?last.data.until:Date.now()+300000,count:active?last.data.count+1:1},last?{onlyIfMatch:last.etag}:{onlyIfNew:true})
 if(!lock.modified)return reply({error:'Повторите попытку'},429)
 let u=await store.get(id,{type:'json'})
 const salt=u?.salt||random(),h=await hash(password,salt)
 if(action==='register'){
 u={nick,salt,h:h.toString('hex'),version:0,state:null}
 if(!(await store.setJSON(id,u,{onlyIfNew:true})).modified)return reply({error:'Этот ник уже занят'},409)
 }else if(!u||!timingSafeEqual(h,Buffer.from(u.h,'hex')))return reply({error:'Неверный ник или пароль'},401)
 const t=random()
 await store.setJSON('s/'+digest(t),{id,until:Date.now()+ttl*1000})
 return reply(result(u),200,t)
 }
 const login=session&&await store.get(session,{type:'json'})
 if(!login||login.until<=Date.now()){if(login)await store.delete(session);return reply({error:'Войдите в аккаунт'},401,'')}
 const row=await store.getWithMetadata(login.id,{type:'json'}),user=row.data
 if(action==='me')return reply(result(user))
 if(nick!==user.nick)return reply({error:'Аккаунт изменился. Обновите страницу.'},409)
 if(action!=='save'||!state||!Array.isArray(state.saved)||!state.journal||!state.subs)return reply({},400)
 user.state=state;user.version++
 if(version!==row.data.version-1||!(await store.setJSON(login.id,user,{onlyIfMatch:row.etag})).modified)return reply({error:'Данные изменились на другом устройстве. Обновите страницу перед повтором.'},409)
 return reply({version:user.version})
 }catch{return reply({error:'Сервис временно недоступен'},503)}
}

