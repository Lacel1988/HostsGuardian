using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;
internal static class BindingAutomationTests
{
    sealed class Validator(Func<EndpointValidationRequest,EndpointValidationResult?> reply):IEndpointValidator
    {
        public int Calls;
        public Task<bool> ProbeAsync(CancellationToken ct)=>Task.FromResult(true);
        public Task<EndpointValidationResult?> ValidateAsync(EndpointValidationRequest r,CancellationToken ct){Calls++;return Task.FromResult(reply(r));}
    }
    public static async Task Run(Func<string,Func<Task>,Task> test)
    {
        static void Check(bool ok,string why){if(!ok)throw new Exception(why);}
        foreach(var failure in new[]{false,true}) await test("Active scope budget survives IP churn; failure cooldown="+failure,async()=>{
            var start=DateTimeOffset.UtcNow;var now=start;double seconds=0;
            var device=new DeviceRegistration(Guid.NewGuid(),"Device","00:11:22:33:44:55","fixture","Admin");
            var policy=FullDnsPolicy.Empty with{Devices=[device]};var ip="192.0.2.20";
            BindingEvidenceRead Evidence()=>new(now,true,[new(ip,device.Mac!,"","Fixture",now){Interface="fixture0",NeighborState="STALE"}]);
            var validator=new Validator(r=>failure?null:new(r.RequestId,r.Address,r.Interface,now,now,now,now,now.AddSeconds(45),"TargetedARP","Confirmed",[device.Mac!],"Fixture"));
            var scope=ActiveValidationScope.Parse("1",device.DeviceId.ToString(),"300",policy,()=>seconds);
            var store=new AddressBindingStore();var producer=new ActiveBindingProducer(store,()=>policy,Evidence,validator,()=>now,true,scope);
            await producer.RefreshAsync(default);Check(validator.Calls==1,"No first attempt");
            now=start.AddSeconds(31);seconds=31;await producer.RefreshAsync(default);
            Check(validator.Calls==1,"Fresh binding or failure cooldown ignored");
            ip="192.0.2.21";now=start.AddSeconds(46);seconds=46;await producer.RefreshAsync(default);
            Check(validator.Calls==(failure?1:2),"IP churn bypassed cooldown or retry missing");
            ip="192.0.2.22";now=start.AddSeconds(100);seconds=100;await producer.RefreshAsync(default);
            Check(validator.Calls==(failure?1:2),"Hard scope budget reset by address change");
            now=start.AddSeconds(301);seconds=301;await producer.RefreshAsync(default);
            Check(validator.Calls==(failure?1:2),"Expired scope probed");
        });
    }
}
