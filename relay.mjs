// Separate relay. Only the Studio has the private key and the orders database.
import http from 'node:http'
import {verify,createHash,randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
const pub=readFileSync('./owner.pem','utf8'),queue=new Map(),receipts=new Map(),responses=new Map(),seen=new Map(),rate=new Map()
const id=()=>randomBytes(24).toString('hex'),hash=x=>createHash('sha256').update(x).digest('hex')
let pricing=null,last=0
const cors={'access-control-allow-origin':'*','access-control-allow-headers':'Content-Type, X-Sign','access-control-allow-methods':'POST, GET, OPTIONS','cache-control':'no-store','content-type':'application/json','x-content-type-options':'nosniff'}
function clean(){for(let m of [queue,receipts,responses,seen,rate])for(let [k,v] of m)if(v.exp<Date.now())m.delete(k)}
setInterval(clean,30000)
http.createServer(async(req,res)=>{
let send=(data,status=200)=>{res.writeHead(status,cors);res.end(JSON.stringify(data))}
if(req.method==='OPTIONS')return send({})
let op=req.url.slice(1)
if(op==='info')return send({pub,pricing,online:Date.now()-last<25000})
if(req.method!=='POST')return send({},404)
try{
let chunks=[],len=0
for await(let ch of req){len+=ch.length;if(len>21000000)return send({},413);chunks.push(ch)}
const raw=Buffer.concat(chunks),body=JSON.parse(raw)
if(op==='sync'){
if(Math.abs(Date.now()-body.time)>120000||!Number.isFinite(body.time)||seen.has(body.nonce)||!verify('sha256',raw,pub,Buffer.from(req.headers['x-sign']||'','base64')))return send({},403)
seen.set(body.nonce,{exp:Date.now()+180000});last=Date.now();pricing=body.pricing
for(let [ticket,result] of body.results||[]){
if(!queue.has(ticket))continue
let v=queue.get(ticket);queue.delete(ticket)
if(v.type==='game')responses.set(ticket,{exp:last+45000,result})
else receipts.set(ticket,{exp:last+3600000,result})}
return send({jobs:Array.from(queue).slice(0,1)})}
if(op==='receipt')return send({result:(receipts.get(body.ticket)||responses.get(body.ticket))?.result,pending:queue.has(body.ticket)})
let ip=hash(req.headers['x-forwarded-for']?.split(',').at(-1)||req.socket.remoteAddress),v=rate.get(ip)||{exp:Date.now()+60000,n:0}
rate.set(ip,v)
if(++v.n>35||queue.size>40||process.memoryUsage().rss>310000000)return send({},429)
let ticket=id()
if(op==='game'&&/^[0-9a-f]{40}$/.test(body.id)){
if(Date.now()-last>25000)return send({offline:true},503)
queue.set(ticket,{type:'game',id:body.id,exp:Date.now()+40000})}
else if(op==='submit'&&typeof body.cipher==='string'&&typeof body.key==='string'&&typeof body.iv==='string'&&len<11500000){
ticket=hash(raw)
if(!receipts.has(ticket))queue.set(ticket,{type:'order',key:body.key,iv:body.iv,cipher:body.cipher,exp:Date.now()+600000})}
else return send({},400)
send({ticket})
}catch{send({},400)}
}).listen(+process.env.PORT||10000,'0.0.0.0')
