using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;
using System.Collections.Immutable;
using System.Text.Json;

internal static class IdentityReconciliationTests
{
    public static Task Run(Action<string,Action> test, Func<string,Func<Task>,Task> asyncTest, string folder)
    {
        void Check(bool yes,string why){if(!yes)throw new Exception(why);}
        void Reject(Action work){try{work();}catch(ArgumentException){return;}throw new Exception("Expected rejection");}
        var now=DateTimeOffset.UtcNow;var id=Guid.NewGuid();const string oldMac="02:00:00:00:00:11",newMac="02:00:00:00:00:22";
        var original=new DeviceRegistration(id,"Fixture printer",oldMac,"fixture","Explicit registration"){Metadata=new("Office","Owner","Printer","Desk")};
        var group=new DeviceGroup(Guid.NewGuid(),"Fixture group",[id],[]);
        var policy=new FullDnsPolicy(4,[],[original],[new(id,"fixture.invalid",DeviceDomainRuleState.Block)])
            {Program=PolicyProgram.Empty with{Groups=[group]},SavedDomains=[new(id,"fixture.invalid")]};
        var updated=IdentityReconciliation.ReplaceMac(policy,id,newMac,true,now);
        var device=updated.Devices.Single();
        NetworkIdentityEvidence Evidence(string mac= newMac,string host="Fixture printer")=>new("192.0.2.12",mac,host,"OBSERVED",now){Interface="fixture0",NeighborState="REACHABLE",ReadAtUtc=now,ConfirmedAtUtc=now};
        LanDeviceObservation Observation(params NetworkIdentityEvidence[] evidence)=>new(Guid.NewGuid(),"SESSION","OBSERVED",now,now,evidence);
        test("Identity replacement preserves DeviceId metadata groups overrides schema4 saved domains",()=>{
            Check(device.DeviceId==id && device.Name==original.Name && device.Metadata==original.Metadata && device.Mac==newMac,"Identity/metadata changed");
            Check(JsonSerializer.Serialize(updated.Program)==JsonSerializer.Serialize(policy.Program) && updated.Overrides.SequenceEqual(policy.Overrides) && (updated.SavedDomains ?? []).SequenceEqual(policy.SavedDomains ?? []),"Policy references lost");
            Check(device.AcceptedNetworkIdentities is {Length:1} h && h[0].Mac==oldMac && h[0].Provenance==IdentityReconciliation.ReplacementProvenance,"Retired history missing");
        });
        test("Identity replacement requires explicit physical confirmation",()=>Reject(()=>IdentityReconciliation.ReplaceMac(policy,id,newMac,false,now)));
        test("Identity history never becomes an enforcement alias",()=>{
            Check(RegisteredMacCorrelation.Find(updated,[oldMac],1,true)==null && RegisteredMacCorrelation.Find(updated,[newMac],1,true)?.DeviceId==id,"Historical alias accepted");
            var binding=new AddressBindingObservation("192.0.2.12",null,id,"Old fixture",now,now.AddSeconds(10),true){MacEvidence=oldMac};
            Check(AddressBindingStore.Resolve(new(1,[binding]),updated,new(DnsTransport.Udp,"192.0.2.12",0,now,null),now).DeviceId==null,"Old binding survived MAC replacement");
        });
        test("Identity replacement cannot adopt another active MAC",()=>Reject(()=>IdentityReconciliation.ReplaceMac(policy with{Devices=policy.Devices.Add(new(Guid.NewGuid(),"Other",newMac,"fixture","Explicit"))},id,newMac,true,now)));
        test("Identity replacement cannot reactivate a retired MAC automatically",()=>Reject(()=>IdentityReconciliation.ReplaceMac(updated,id,oldMac,true,now)));
        test("Identity replacement rejects multicast and zero MAC",()=>{Reject(()=>IdentityReconciliation.ReplaceMac(policy,id,"01:00:00:00:00:22",true,now));Reject(()=>IdentityReconciliation.ReplaceMac(policy,id,"00:00:00:00:00:00",true,now));});
        test("Identity suggestion remains unverified and no policy mutation",()=>{
            var s=IdentityReconciliation.Suggest(policy,Observation(Evidence()),now);Check(s.State=="SUGGESTED" && s.DeviceId==id && policy.Devices.Single().Mac==oldMac,"Suggestion changed identity");
        });
        test("Similar named registrations are conflicted not merged",()=>{
            var duplicate=policy with{Devices=policy.Devices.Add(new(Guid.NewGuid(),original.Name,"02:00:00:00:00:33","fixture","Explicit"))};
            Check(IdentityReconciliation.Suggest(duplicate,Observation(Evidence()),now).State=="CONFLICTED","Ambiguous candidate chosen");
        });
        test("Missing stale and contradictory observations do not suggest identity",()=>{
            Check(IdentityReconciliation.Suggest(policy,Observation(),now).State=="UNKNOWN","Empty suggested");
            Check(IdentityReconciliation.Suggest(policy,Observation(Evidence() with{ObservedAtUtc=now.AddMinutes(-6)}),now).State=="UNKNOWN","Stale suggested");
            Check(IdentityReconciliation.Suggest(policy,Observation(Evidence(),Evidence("02:00:00:00:00:44")),now).DeviceId==null,"Multiple MAC merged");
        });
        test("Old clients dropping retired history are rejected",()=>{
            var stripped=updated with{Devices=[device with{AcceptedNetworkIdentities=null}]};
            Check(IdentityReconciliation.TransitionFailure(updated,stripped,true,now)!=null,"History silently lost");
        });
        test("Admin approval and fresh history required at Engine mutation boundary",()=>{
            Check(IdentityReconciliation.TransitionFailure(policy,updated,false,now)!=null,"Non Admin permitted");
            Check(IdentityReconciliation.TransitionFailure(policy,updated,true,now)==null,"Valid update rejected");
            Check(IdentityReconciliation.TransitionFailure(policy,updated,true,now.AddMinutes(6))!=null,"Expired approval accepted");
            Check(IdentityReconciliation.TransitionFailure(policy,policy with{Devices=[original with{Mac=newMac}]},true,now)!=null,"History bypass accepted");
        });
        test("Schema4 policy backup restores identity history and saved domains",()=>{
            var restored=PolicyBackup.Import(PolicyBackup.Export(updated));Check(restored.SchemaVersion==4 && restored.Devices.Single().AcceptedNetworkIdentities?.Single().Mac==oldMac && restored.SavedDomains?.Length==1,"Roundtrip lost state");
        });
        test("Identity history capacity fails closed without pruning",()=>{
            var full=policy with{Devices=[original with{AcceptedNetworkIdentities=Enumerable.Range(30,8).Select(n=>new AcceptedNetworkIdentity($"02:00:00:00:01:{n:X2}","fixture","Retired",now)).ToArray()}]};
            Reject(()=>IdentityReconciliation.ReplaceMac(full,id,newMac,true,now));
        });
        test("Engine identity CAS persistence restart and legacy downgrade protection",()=>{
            var path=Path.Combine(folder,"identity-reconciliation-policy.json");var rules=new RuleStore("identity-fixture");
            var service=new PolicyApplicationService(rules,new PolicyPersistence(path));service.InitializeForStartup();
            var initial=service.ReadFullPolicy();Check(service.ReplaceFull(new(initial.Revision,policy,initial.InstanceId)).Success,"Initial seed failed");
            var read=service.ReadFullPolicy();var request=new FullPolicyReplace(read.Revision,updated,read.InstanceId);
            Check(!service.ReplaceFull(request).Success,"Legacy token-only identity mutation allowed");
            Check(!service.ReplaceFull(request with{ExpectedInstanceId="wrong"},true).Success,"Instance conflict ignored");
            Check(!service.ReplaceFull(request with{ExpectedRevision=-1},true).Success,"Revision conflict ignored");
            Check(service.ReplaceFull(request,true).Success,"Admin update failed");
            Check(!service.ReplaceFull(request,true).Success,"Stale replay accepted");
            var restored=new PolicyApplicationService(new RuleStore("identity-restart"),new PolicyPersistence(path));restored.InitializeForStartup();
            var restoredRead=restored.ReadFullPolicy();Check(restoredRead.Policy.Devices.Single().DeviceId==id && restoredRead.Policy.Devices.Single().Mac==newMac,"Restart lost identity");
            var dropped=restoredRead.Policy with{Devices=[restoredRead.Policy.Devices.Single() with{AcceptedNetworkIdentities=null}]};
            Check(!restored.ReplaceFull(new(restoredRead.Revision,dropped,restoredRead.InstanceId),true).Success,"Old client history loss allowed");
        });
        test("New registration and delete-recreate cannot steal current or retired MAC",()=>{
            var claimant=new DeviceRegistration(Guid.NewGuid(),"Other",oldMac,"fixture","Explicit");
            Check(IdentityReconciliation.TransitionFailure(updated,updated with{Devices=updated.Devices.Add(claimant)},true,now)!=null,"Retired MAC stolen");
            Check(IdentityReconciliation.TransitionFailure(policy,policy with{Devices=[claimant]},true,now)!=null,"Delete-recreate stole active MAC");
            Check(IdentityReconciliation.TransitionFailure(policy,policy with{Devices=policy.Devices.Add(claimant)},true,now)!=null,"New duplicate MAC accepted");
        });
        test("MAC replacement preserves original provenance and saved domain memberships",()=>{
            Check(IdentityReconciliation.TransitionFailure(policy,updated with{SavedDomains=[]},true,now)!=null,"Saved domains lost");
            Check(IdentityReconciliation.TransitionFailure(policy,updated with{Devices=[device with{Provenance="Rewritten"}]},true,now)!=null,"Registration provenance rewritten");
        });
        test("Unknown nested policy properties fail closed for identity changes",()=>{
            var options=new JsonSerializerOptions(PolicyPersistence.JsonOptions){UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow};
            var json=JsonSerializer.SerializeToNode(new FullPolicyReplace(1,updated,"fixture"),options)!;
            json["policy"]!["devices"]![0]!["futureIdentityAuthority"]="unknown";
            try{json.Deserialize<FullPolicyReplace>(options);}catch(JsonException){return;}throw new Exception("Unknown identity property dropped");
        });
        return Task.CompletedTask;
    }
}
