
const COOKIE = "lavender_admin";
const encoder = new TextEncoder();

function reply(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function b64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) {
    s += String.fromCharCode(b);
  }
  return btoa(s);
}

function unb64(s) {
  const raw = atob(s.replace(/\s/g, ""));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function encodeBase64(text) {
  return b64(encoder.encode(text));
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret),
    {name:"HMAC",hash:"SHA-256"},
    false, ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign("HMAC",key,encoder.encode(value))
  );
}

async function sha1(value) {
  const digest = await crypto.subtle.digest(
    "SHA-1",encoder.encode(value)
  );

  return [...new Uint8Array(digest)]
    .map(x=>x.toString(16).padStart(2,"0")).join("");
}

async function makeSession(secret) {
  const payload = encodeBase64(JSON.stringify({
    expires:Date.now()+8*60*60*1000
  }));

  const signature = b64(await hmac(payload,secret));
  return payload+"."+signature;
}

async function validSession(request,secret) {
  const cookies=request.headers.get("Cookie")||"";
  const match=cookies.match(/(?:^|;\s*)lavender_admin=([^;]+)/);

  if(!match)return false;

  const parts=match[1].split(".");
  if(parts.length!==2)return false;

  try {
    const key=await crypto.subtle.importKey(
      "raw",encoder.encode(secret),
      {name:"HMAC",hash:"SHA-256"},
      false,["verify"]
    );

    const valid=await crypto.subtle.verify(
      "HMAC",key,unb64(parts[1]),encoder.encode(parts[0])
    );

    if(!valid)return false;

    const payload=JSON.parse(
      new TextDecoder().decode(unb64(parts[0]))
    );

    return payload.expires>Date.now();
  } catch {
    return false;
  }
}

function sameOrigin(request) {
  return request.headers.get("Origin")===new URL(request.url).origin;
}

async function githubRequest(env,method,body) {
  const branch=env.GH_BRANCH||"main";

  const url=
    `https://api.github.com/repos/${env.GH_OWNER}/${env.GH_REPO}/contents/products.json`;

  const headers={
    "Authorization":`Bearer ${env.GH_TOKEN}`,
    "Accept":"application/vnd.github+json",
    "X-GitHub-Api-Version":"2022-11-28",
    "User-Agent":"Lavender-Boutique"
  };

  const currentResponse=await fetch(
    url+`?ref=${encodeURIComponent(branch)}`,
    {headers}
  );

  let sha;

  if(currentResponse.ok) {
    const current=await currentResponse.json();
    sha=current.sha;
  } else if(currentResponse.status!==404) {
    throw new Error("Could not read GitHub catalogue.");
  }

  if(method==="GET") {
    if(!currentResponse.ok) {
      throw new Error("Products file not found.");
    }

    const current=await currentResponse.json();

    return JSON.parse(
      new TextDecoder().decode(unb64(current.content))
    );
  }

  const payload={
    message:"Update Lavender Boutique products",
    content:encodeBase64(JSON.stringify(body,null,2)),
    branch
  };

  if(sha)payload.sha=sha;

  const saved=await fetch(url,{
    method:"PUT",
    headers:{
      ...headers,
      "Content-Type":"application/json"
    },
    body:JSON.stringify(payload)
  });

  if(!saved.ok) {
    throw new Error("GitHub could not save products. Check permissions.");
  }

  return {success:true};
}

async function handle({request,env}) {
  const url=new URL(request.url);
  const path=url.pathname;
  const method=request.method;

  if(!env.ADMIN_PASSWORD || !env.SESSION_SECRET ||
     !env.GH_TOKEN || !env.GH_OWNER || !env.GH_REPO ||
     !env.CLOUDINARY_CLOUD_NAME ||
     !env.CLOUDINARY_API_KEY ||
     !env.CLOUDINARY_API_SECRET) {
    return reply({error:"Server settings are incomplete."},500);
  }

  if(path==="/api/products" && method==="GET") {
    return reply(await githubRequest(env,"GET"));
  }

  if(path==="/api/session" && method==="GET") {
    return reply({
      authenticated:await validSession(request,env.SESSION_SECRET)
    });
  }

  if(!sameOrigin(request)) {
    return reply({error:"Invalid origin."},403);
  }

  if(path==="/api/login" && method==="POST") {
    const body=await request.json();

    if(String(body.password||"")!==env.ADMIN_PASSWORD) {
      return reply({error:"Incorrect password."},401);
    }

    const token=await makeSession(env.SESSION_SECRET);

    return reply({success:true},200,{
      "Set-Cookie":
        `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
    });
  }

  if(path==="/api/logout" && method==="POST") {
    return reply({success:true},200,{
      "Set-Cookie":
        `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
    });
  }

  if(!await validSession(request,env.SESSION_SECRET)) {
    return reply({error:"Please log in first."},401);
  }

  if(path==="/api/sign-upload" && method==="POST") {
    const timestamp=Math.floor(Date.now()/1000);
    const public_id="lavender_"+crypto.randomUUID();
    const folder="lavender-boutique";

    const signature=await sha1(
      `folder=${folder}&public_id=${public_id}&timestamp=${timestamp}`+
      env.CLOUDINARY_API_SECRET
    );

    return reply({
      cloud_name:env.CLOUDINARY_CLOUD_NAME,
      api_key:env.CLOUDINARY_API_KEY,
      timestamp,
      public_id,
      folder,
      signature
    });
  }

  if(path==="/api/products" && method==="PUT") {
    const body=await request.json();

    if(!Array.isArray(body.products)||body.products.length>500) {
      return reply({error:"Invalid product catalogue."},400);
    }

    for(const p of body.products) {
      if(!p.id||!p.name||p.name.length>120||
         !Number.isFinite(Number(p.price))||Number(p.price)<=0||
         !p.image_url||!p.public_id||
         !p.public_id.startsWith("lavender_")) {
        return reply({error:"Invalid product details."},400);
      }

      try {
        const image=new URL(p.image_url);

        if(image.protocol!=="https:"||
           image.hostname!=="res.cloudinary.com"||
           !image.pathname.includes(
             `/${env.CLOUDINARY_CLOUD_NAME}/image/upload/`
           )) {
          return reply({error:"Invalid Cloudinary image."},400);
        }
      } catch {
        return reply({error:"Invalid image URL."},400);
      }
    }

    await githubRequest(env,"PUT",{
      products:body.products
    });

    return reply({success:true});
  }

  return reply({error:"Not found."},404);
}

export async function onRequest(context) {
  try {
    return await handle(context);
  } catch(error) {
    console.error(error);
    return reply({error:"Something went wrong. Please try again."},500);
  }
}

