import { describe, expect, it } from "vitest";
import { canonicalOwnerGrant, isCompanyOwnerGrant, listedOwner, readOwnerPolicy } from "../../src/domain/tokens/owner-policy";
import { issueClientAccessToken } from "../../src/domain/tokens/token-service";
describe("reserved owner grants",()=>{
  it("never signs an owner-shaped direct machine, agent, template or re-scoped token",async()=>{
    for(const extraClaims of [{ns:"company",db:"main",ac:"owner"},{NS:"company","https://surrealdb.com/database":"main",AC:"owner"},{ns:"other",NS:"company",db:"main",ac:"owner"}]){
      expect(isCompanyOwnerGrant(extraClaims)).toBe(true);
      await expect(issueClientAccessToken({client:{clientId:"fixture"} as never,extraClaims,issuer:"https://idp.example.test",scope:"",signer:{} as never,subject:"fixture",tenantId:"test"})).rejects.toThrow("access_denied");
    }
    for (const rl of [null, [], ["Viewer"], ["Owner", "Editor"], "Owner"]) {
      expect(canonicalOwnerGrant({ns:"company", db:"main", ac:"owner", rl})).toBe(false);
    }
    expect(canonicalOwnerGrant({ns:"company", db:"main", ac:"owner", rl:["Owner"]})).toBe(true);
    expect(isCompanyOwnerGrant({ns:"main",db:"ws_fixture",ac:"owner",rl:["Owner"]})).toBe(false);
    expect(canonicalOwnerGrant({ns:"company",db:"main",ac:"owner",AC:"agent"})).toBe(false);
    expect(canonicalOwnerGrant({ns:"company",db:"main",ac:"owner",RL:["Owner"]})).toBe(false);
  });
  it("missing, unreadable, malformed, wildcard or partially invalid config never lists anyone",()=>{
    for(const env of [{}, {get COMPANY_OWNER_POLICY(){throw Error()}}, {COMPANY_OWNER_POLICY:"bad"},
      ...[[],["*"],["ok","*"],["ok","ok"]].map(subjects=>({COMPANY_OWNER_POLICY:JSON.stringify({tenant:"t",client:"c",subjects})}))]){
      expect(listedOwner(readOwnerPolicy(env),"t","c","ok")).toBe(false);
    }
  });
});
