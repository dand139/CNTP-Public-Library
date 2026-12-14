// SPMI V1 staging API. Existing Control Centre administrator only.
const url=Deno.env.get("SUPABASE_URL")!;
const secret=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const origin="https://dand139.github.io";
const headers={"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Headers":"authorization, content-type, apikey","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json","Cache-Control":"no-store","Vary":"Origin"};
const reply=(status:number,data:unknown)=>new Response(JSON.stringify(data),{status,headers});
const service={apikey:secret,Authorization:"Bearer "+secret};
const fields="reference_id,title,english_title,authors,publication_year,language,publication_type,publication_source,identifier,source_url,abstract,apa_citation";
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(req.method!=="POST")return reply(405,{error:"Method not allowed"});
 try{
 const token=req.headers.get("authorization");
 if(!token?.startsWith("Bearer "))return reply(401,{error:"Authentication required"});
 const user=await fetch(url+"/auth/v1/user",{headers:{apikey:secret,Authorization:token}});
 if(!user.ok)return reply(401,{error:"Invalid session"});
 const {id}=await user.json();
 if(typeof id!=="string"||!/^[0-9a-f-]{36}$/i.test(id))return reply(401,{error:"Invalid identity"});
 let sid;try{const part=token.slice(7).split(".")[1];const payload=JSON.parse(atob(part.replace(/-/g,"+").replace(/_/g,"/")));sid=payload.session_id;}catch{return reply(401,{error:"Invalid session"});}
 if(typeof sid!=="string"||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sid))return reply(401,{error:"Invalid session"});
 const session=await fetch(url+"/rest/v1/rpc/cntp_library_session_valid",{method:"POST",headers:{...service,"Content-Type":"application/json"},body:JSON.stringify({p_user:id,p_session:sid})});
 if(!session.ok)return reply(503,{error:"Session validation unavailable"});
 if(await session.json()!==true)return reply(401,{error:"Session expired or revoked"});
 const admin=await fetch(url+"/rest/v1/control_centre_admins?select=user_id&user_id=eq."+id,{headers:service});
 if(!admin.ok)return reply(503,{error:"Authorization unavailable"});
 if(!(await admin.json()).length)return reply(403,{error:"Access denied"});
 const rate=await fetch(url+"/rest/v1/rpc/cntp_library_rate_check",{method:"POST",headers:{...service,"Content-Type":"application/json"},body:JSON.stringify({p_user:id})});
 if(!rate.ok)return reply(503,{error:"Rate control unavailable"});
 if(await rate.json()!==true)return new Response(JSON.stringify({error:"Too many requests. Wait one minute and try again."}),{status:429,headers:{...headers,"Retry-After":"60"}});
 const raw=await req.text();if(raw.length>4096)return reply(413,{error:"Request too large"});
 let b;try{b=JSON.parse(raw)}catch{return reply(400,{error:"Invalid JSON"})}
 if(!b||typeof b!=="object"||Array.isArray(b))return reply(400,{error:"Invalid request"});
 if(b.action==="facets"){
 const sets:Record<string,Set<string>>={language:new Set(),publication_type:new Set(),publication_year:new Set()};
 for(let offset=0;offset<100000;offset+=500){
 const params=new URLSearchParams({select:"language,publication_type,publication_year",order:"reference_id.asc",limit:"500",offset:String(offset)});
 const res=await fetch(url+"/rest/v1/cntp_public_library_preview?"+params,{headers:service});
 if(!res.ok)return reply(502,{error:"Filters unavailable"});
 const rows=await res.json();
 for(const row of rows)for(const k of Object.keys(sets))if(row[k]!=null&&String(row[k]).trim())sets[k].add(String(row[k]));
 if(rows.length<500)return reply(200,{facets:Object.fromEntries(Object.entries(sets).map(([k,v])=>[k,[...v].sort((a,b)=>k==="publication_year"?Number(b)-Number(a):a.localeCompare(b))]))});
 }
 return reply(503,{error:"Filter limit exceeded"});
 }
 const page=Number(b.page??0);if(!Number.isInteger(page)||page<0||page>1000)return reply(400,{error:"Invalid page"});
 const q=new URLSearchParams({select:fields,order:"publication_year.desc.nullslast,reference_id.asc",limit:"20",offset:String(page*20)});
 for(const k of ["language","publication_type","publication_year"]){if(b[k]!=null&&b[k]!==""){const v=String(b[k]);if(v.length>100||/[(),"]/u.test(v))return reply(400,{error:"Invalid filter"});if(k==="publication_year"&&!/^\d{4}$/.test(v))return reply(400,{error:"Invalid year"});q.set(k,"eq."+v)}}
 const search=String(b.q??"").trim();if(search.length>160)return reply(400,{error:"Search too long"});
 if(search){const words=search.split(/\s+/).filter(Boolean);if(words.length>8||words.some(w=>!/^[\p{L}\p{N}\p{M}'’\-]+$/u.test(w)))return reply(400,{error:"Use letters, numbers, spaces or hyphens"});q.set("and","("+words.map(w=>"or("+["title","english_title","authors","abstract","identifier","publication_source"].map(k=>k+".ilike.*"+w+"*").join(",")+")").join(",")+")")}
 const result=await fetch(url+"/rest/v1/cntp_public_library_preview?"+q,{headers:{...service,Prefer:"count=exact"}});
 if(!result.ok)return reply(502,{error:"Search unavailable"});
 const rows=await result.json();const total=Number(result.headers.get("content-range")?.split("/")[1]??rows.length);
 return reply(200,{rows,total,page,pageSize:20});
 }catch{return reply(500,{error:"Request failed"})}
});