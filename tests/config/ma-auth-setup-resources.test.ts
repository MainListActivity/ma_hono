import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const account = "a".repeat(32);
const selectedZone = "1".repeat(32);
const unrelatedZone = "2".repeat(32);
const previous = "11111111-1111-4111-8111-111111111111";
const uploaded = "22222222-2222-4222-8222-222222222222";
const concurrent = "33333333-3333-4333-8333-333333333333";

const mockBody = String.raw`
const fs=require('node:fs'), path=require('node:path');
const args=process.argv.slice(2);
const fixture=JSON.parse(fs.readFileSync(process.env.FIXTURE_CONFIG,'utf8'));
const record=(entry)=>fs.appendFileSync(process.env.FIXTURE_LOG,JSON.stringify(entry)+'\n');
const val=(flag)=>{const i=args.indexOf(flag);return i<0?undefined:args[i+1];};
const exists=()=>fs.existsSync(process.env.FIXTURE_ACTIVE);
const emit=(body)=>console.log(JSON.stringify(body));
const die=(reason)=>{console.error('unexpected mock command: '+reason);process.exit(91);};
const {account,selectedZone,unrelatedZone,previous,uploaded,concurrent}=fixture;
const identityDb="44444444-4444-4444-8444-444444444444", receiptDb="55555555-5555-4555-8555-555555555555";
const timestamp="2026-12-23T08:00:00.000Z";
if(path.basename(process.argv[1])==='pnpm'){
  if(args[0]!=='exec'||args[1]!=='wrangler') die('pnpm');
  const sub=args.slice(2);
  const op=sub.slice(0,3).filter(s=>!s.startsWith('--')).join(' ');
  const command=val('--command')??'';
  if(op.startsWith('d1 list')){
    record({kind:'pnpm',op:'d1 list',write:false});
    emit([{name:'ma-hono',uuid:identityDb},{name:'ma-auth-w5-receipts',uuid:receiptDb}]);
  }else if(op.startsWith('kv namespace list')){
    record({kind:'pnpm',op:'kv namespace list',write:false});
    emit(['ADMIN_SESSIONS_KV','USER_SESSIONS_KV','REGISTRATION_TOKENS_KV'].map((title,i)=>({title,id:String(i+3).repeat(32)})));
  }else if(op.startsWith('d1 execute')){
    if(!/^SELECT /.test(command)) die('d1 SQL');
    record({kind:'pnpm',op:'d1 execute read-only',write:false});
    emit([{success:true,results:command.includes('sqlite_schema')?[{n:0}]:[{schema_version:1}]}]);
  }else if(op.startsWith('d1 migrations apply')){
    record({kind:'pnpm',op:'d1 migrations apply',write:true});
  }else if(sub[0]==='deploy'){
    record({kind:'pnpm',op:'deploy',write:true,cimdFlags:sub.filter(x=>/^CIMD_(?:PUBLIC_FETCH|ADVERTISE):/.test(x))});
    fs.writeFileSync(process.env.FIXTURE_ACTIVE,'deployed');
    console.log('Current Version ID: '+uploaded);
  }else if(op.startsWith('deployments list')){
    record({kind:'pnpm',op:'deployments list',write:false});
    emit([{created_on:timestamp,versions:[{version_id:uploaded,percentage:100}]}]);
  }else if(op.startsWith('versions view')){
    record({kind:'pnpm',op:'versions view',write:false});
    emit({id:uploaded,resources:{bindings:[
      {name:'DB',type:'d1',id:identityDb},{name:'WORKSPACE_SCOPE_RECEIPT_DB',type:'d1',id:receiptDb},
      {name:'WORKSPACE_SCOPE_RECEIPT_AUTHORITY',type:'service',service:'surreal-ck-hono-edge'}
    ]}});
  }else die(op);
  process.exit(0);
}
const raw=args.find(x=>x.startsWith('https://'));
if(!raw) die('curl URL');
const u=new URL(raw);
const method=val('-X')??val('--request')??(val('-d')||val('--data')?'POST':'GET');
const body=val('-d')??val('--data');
record({kind:'curl',op:method,url:u.hostname+u.pathname,query:u.search,
  write:method!=='GET',...(body?{body:JSON.parse(body)}:{})});
let payload, code=200;
const ok=result=>({success:true,result});
if(u.pathname.endsWith('/schedules')) {
  payload=ok({schedules:[{cron:'2,7,12,17,22,27,32,37,42,47,52,57 * * * *'}]});
}else if(u.pathname.endsWith('/zones')){
  const other={name:'other.example',status:'active',id:unrelatedZone,account:{id:account}};
  const target={name:'maplayer.top',status:'active',id:selectedZone,account:{id:account}};
  if(fixture.zone==='wrong-account')target.account.id='b'.repeat(32);
  if(fixture.zone==='inactive')target.status='pending';
  let zones=fixture.zone==='missing'?[other]:[other,target];
  if(fixture.zone==='duplicate')zones.push({...target,id:'3'.repeat(32)});
  // The old unfiltered request really returns only the first result; even a
  // filtered request need not be trusted to have removed unrelated records.
  if(u.searchParams.get('per_page')==='1')zones=zones.slice(0,1);
  payload={...ok(zones),result_info:{total_pages:1}};
}else if(u.pathname.endsWith('/workers/scripts/ma-auth/deployments')){
  const failed=exists()&&fs.readFileSync(process.env.FIXTURE_ACTIVE,'utf8')==='probe-failed';
  if(failed&&fixture.liveOnFailure==='unknown'){code=503;payload={success:false};}
  else {
    const version=failed&&fixture.liveOnFailure==='concurrent'?concurrent:exists()?uploaded:previous;
    const versions=fixture.active==='split'?[
      {version_id:previous,percentage:50},{version_id:concurrent,percentage:50},
    ]:[{version_id:version,percentage:100}];
    payload=ok({deployments:[{versions}]});
  }
}else if(/\/workers\/routes$/.test(u.pathname)){
  payload=ok(method==='GET'?[]:{});
}else if(u.pathname.endsWith('/pages/projects/ma-hono-admin/domains')){
  payload=ok(method==='GET'?[]:{});
}else if(u.pathname.endsWith('/pages/projects/ma-hono-admin')){
  payload=ok({name:'ma-hono-admin'});
}else if(u.pathname==='/t/ck/scope-receipt/status'){
  if(fixture.probe==='http' || fixture.probe==='invalid') fs.writeFileSync(process.env.FIXTURE_ACTIVE,'probe-failed');
  if(fixture.probe==='http'){code=404;payload='404 Not Found';}
  else if(fixture.probe==='invalid')payload={unexpected:true};
  else payload={protocol:'workspace-scope-receipt/v1',mode:'enabled',bindingsReady:true};
}else die(u.pathname);
const serialized=typeof payload==='string'?payload:JSON.stringify(payload);
if(val('--output'))fs.writeFileSync(val('--output'),serialized);
if(val('--write-out'))process.stdout.write(String(code));
else if(!val('--output') && !(args.includes('--fail')&&code>=400))process.stdout.write(serialized);
if(args.includes('--fail')&&code>=400){console.error('curl: (22) HTTP '+code);process.exit(22);}
`;

type Scenario = {
  root?: string | null;
  envDomain?: string;
  ci?: boolean;
  ref?: string;
  active?: "split";
  zone?: "missing" | "duplicate" | "wrong-account" | "inactive";
  probe?: "http" | "invalid";
  liveOnFailure?: "concurrent" | "unknown";
};

function run(options: Scenario = {}) {
  const root = mkdtempSync(join(tmpdir(), "ma-auth-release-sandbox-"));
  try {
    const scripts = join(root, "scripts");
    const binaries = join(root, "bin");
    mkdirSync(scripts); mkdirSync(binaries);
    for (const name of ["setup-cf-resources.sh", "ma-auth-deploy-plan.mjs"]) copyFileSync(resolve("scripts", name), join(scripts, name));
    copyFileSync(resolve("wrangler.jsonc"), join(root, "wrangler.jsonc"));
    const pin = join(scripts, "ma-auth-production-target.json");
    if (options.root === undefined) copyFileSync(resolve("scripts", "ma-auth-production-target.json"), pin);
    else if (options.root !== null) writeFileSync(pin, JSON.stringify({ rootDomain: options.root }));
    const logfile = join(root, "events.ndjson");
    const fixtureFile = join(root, "fixture.json");
    writeFileSync(logfile, "");
    writeFileSync(fixtureFile, JSON.stringify({ ...options, account, selectedZone, unrelatedZone, previous, uploaded, concurrent }));
    for (const name of ["curl", "pnpm"]) writeFileSync(join(binaries, name),
      `#!${process.execPath}\n${mockBody}`, { mode: 0o700 });
    const result = spawnSync("bash", [join(scripts, "setup-cf-resources.sh")], {
      cwd: root, encoding: "utf8", timeout: 10_000, env: {
        PATH: binaries + ":" + (process.env.PATH ?? "/usr/bin:/bin"),
        HOME: root, GITHUB_ACTIONS: options.ci === false ? "false" : "true",
        GITHUB_REF: options.ref ?? "refs/heads/main", CLOUDFLARE_ACCOUNT_ID: account,
        CLOUDFLARE_API_TOKEN: "synthetic-release-fixture", FIXTURE_CONFIG: fixtureFile,
        FIXTURE_LOG: logfile, FIXTURE_ACTIVE: join(root, "worker-active"),
        ...(options.envDomain === undefined ? {} : { ROOT_DOMAIN: options.envDomain }),
      },
    });
    if (result.error) throw result.error;
    type Event = { kind: "curl" | "pnpm"; op: string; url?: string; query?: string; write: boolean; body?: unknown; cimdFlags?: string[] };
    const events = readFileSync(logfile, "utf8").trim().split("\n").filter(Boolean).map(line => JSON.parse(line) as Event);
    return { status: result.status, log: result.stdout + result.stderr, events, writes: events.filter(event => event.write) };
  } finally { rmSync(root, { recursive: true, force: true }); }
}

describe("ma-auth actual production setup script with mocked providers", () => {
  it("finds the pinned active Zone even behind another Zone, before any external write", () => {
    const result = run();
    expect(result.status, result.log).toBe(0);
    const zone = result.events.find(x => x.url?.endsWith("/zones"));
    expect(zone?.query).toContain("name=maplayer.top");
    expect(result.events.indexOf(zone!)).toBeLessThan(result.events.indexOf(result.writes[0]!));
    const writes = result.writes.filter(x => x.kind === "curl");
    expect(writes.map(x => [x.url, x.body])).toEqual([
      [`api.cloudflare.com/client/v4/zones/${selectedZone}/workers/routes`, { pattern: "auth.maplayer.top/api/*", script: "ma-auth" }],
      [`api.cloudflare.com/client/v4/zones/${selectedZone}/workers/routes`, { pattern: "o.maplayer.top/*", script: "ma-auth" }],
      [`api.cloudflare.com/client/v4/accounts/${account}/pages/projects/ma-hono-admin/domains`, { name: "auth.maplayer.top" }],
    ]);
    expect(result.events.some(x => x.url === "o.maplayer.top/t/ck/scope-receipt/status")).toBe(true);
  });

  for (const [name, scenario] of [
    ["missing config", { root: null }], ["empty repo value", { root: "" }],
    ["wrong repo value", { root: "other.example" }], ["empty override", { envDomain: "" }],
    ["wrong override", { envDomain: "other.example" }], ["no Zone", { zone: "missing" }],
    ["non-main dispatch", { ref: "refs/heads/preview" }], ["unacknowledged local invocation", { ci: false }],
    ["duplicate Zone", { zone: "duplicate" }], ["wrong account", { zone: "wrong-account" }],
    ["inactive Zone", { zone: "inactive" }],
  ] as const) {
    it(`makes zero external writes: ${name}`, () => {
      const result = run(scenario);
      expect(result.status, result.log).not.toBe(0);
      expect(result.writes).toEqual([]);
      expect(result.log).toContain("stage=production_target status=refused");
    });
  }

  it("refuses any external write when there is not one currently active rollback version", () => {
    const result = run({ active: "split" });
    expect(result.status).toBe(1);
    expect(result.writes).toEqual([]);
    expect(result.log).toContain("stage=rollback_preflight status=refused reason=no_verified_single_active_version");
  });

  it("reports the current active version and exact previously active rollback point on HTTP failure", () => {
    const result = run({ probe:"http",liveOnFailure:"concurrent" });
    expect(result.status).toBe(1);
    expect(result.log).toContain(`stage=w5_public_readback status=unavailable http=404 active_version=${concurrent} rollback_version=${previous}`);
    expect(result.log).not.toContain("synthetic-release-fixture");
    expect(result.events.at(-1)?.url).toMatch(/\/workers\/scripts\/ma-auth\/deployments$/);
    expect(result.writes.some(x => x.url?.endsWith("/deployments"))).toBe(false);
  });

  it("reports invalid public JSON and does not label an unavailable active version as verified", () => {
    const result = run({ probe:"invalid",liveOnFailure:"unknown" });
    expect(result.status).toBe(1);
    expect(result.log).toContain(`stage=w5_public_readback status=invalid_response http=200 active_version=unknown rollback_version=${previous}`);
    expect(result.writes.some(x => x.url?.endsWith("/deployments"))).toBe(false);
  });
});
