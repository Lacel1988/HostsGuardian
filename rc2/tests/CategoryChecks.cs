using System.Collections.Immutable;
using System.Text.Json;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;

// Synthetic HTTPS lifecycle through the existing Admin/CAS metadata contract.
internal static class CategoryChecks
{
    public static async Task Run(PolicyApplicationService policy, Guid id, string admin, string op, string observer,
        Func<string,string,string?,object?,bool,Task<System.Net.Http.HttpResponseMessage>> send,
        Action<string,bool> check, string policyFile)
    {
        var options=new JsonSerializerOptions(JsonSerializerDefaults.Web);
        async Task<JsonElement> Read(string path)
        {
            using var response=await send(path,"GET",admin,null,true);
            response.EnsureSuccessStatusCode();
            using var document=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            return document.RootElement.Clone();
        }
        object Body(FullPolicyRead read, string type) => new {
            expectedRevision=read.Revision,expectedInstanceId=read.InstanceId,
            policy=JsonSerializer.SerializeToNode(read.Policy with { Devices=read.Policy.Devices.Select(d=>
                d.DeviceId==id?DeviceIdentityProjection.ConfirmType(d,type):d).ToImmutableArray() },options) };
        var original=policy.ReadFullPolicy();
        var originalDevice=original.Policy.Devices.Single(d=>d.DeviceId==id);
        var now=DateTimeOffset.UtcNow;
        LanObservationStore.Shared.Observe([new("192.0.2.230",originalDevice.Mac!,"fixture-tv","Synthetic category fixture",now)],now);
        async Task<JsonElement> Observation() => (await Read("/v2/discovery")).EnumerateArray().Single(d=>
            d.GetProperty("evidence").EnumerateArray().Any(e=>e.GetProperty("address").GetString()=="192.0.2.230")).Clone();
        var before=await Observation();
        var bindings=await Read("/v2/bindings");
        check("Category fixture starts with inferred TV and associated registration",
            before.GetProperty("classification").GetProperty("deviceType").GetString()=="TV" &&
            before.GetProperty("identity").GetProperty("deviceId").GetGuid()==id);
        var body=Body(original,"Streaming");
        foreach(var (role,session,status) in new (string,string?,int)[]{("Operator",op,403),("Observer",observer,403),("Bearer only",null,401)})
        {
            using var denied=await send("/v2/policy/replace","POST",session,body,true);
            check(role+" cannot write category through direct HTTPS",(int)denied.StatusCode==status);
        }
        using(var noBearer=await send("/v2/policy/replace","POST",admin,body,false))
            check("Category write still requires management bearer",(int)noBearer.StatusCode==401);
        check("Denied category requests leave policy unchanged",JsonSerializer.Serialize(original)==JsonSerializer.Serialize(policy.ReadFullPolicy()));
        using(var saved=await send("/v2/policy/replace","POST",admin,body,true))
            check("Admin corrects inferred category through HTTPS",saved.IsSuccessStatusCode);
        using(var replay=await send("/v2/policy/replace","POST",admin,body,true))
            check("Category stale revision rejected",(int)replay.StatusCode==409);
        var proof=await Read("/v2/policy");
        var savedPolicy=proof.GetProperty("policy").Deserialize<FullDnsPolicy>(options)!;
        var savedDevice=savedPolicy.Devices.Single(d=>d.DeviceId==id);
        check("Server readback retains manual category",savedDevice.Metadata?.Type=="Streaming");
        var unchanged=savedPolicy with {Devices=savedPolicy.Devices.Select(d=>d.DeviceId==id?d with {Metadata=originalDevice.Metadata}:d).ToImmutableArray()};
        check("Category preserves DeviceId MAC accepted identities rules groups schedules and other devices",
            JsonSerializer.Serialize(unchanged)==JsonSerializer.Serialize(original.Policy));
        var after=await Observation();
        check("Category preserves observed hostname addresses MAC timestamps fingerprint and observation ID",
            after.GetProperty("observationDeviceId").GetGuid()==before.GetProperty("observationDeviceId").GetGuid() &&
            after.GetProperty("evidence").GetRawText()==before.GetProperty("evidence").GetRawText() &&
            after.GetProperty("classification").GetProperty("evidence").GetRawText()==before.GetProperty("classification").GetProperty("evidence").GetRawText() &&
            after.GetProperty("classification").GetProperty("deviceType").GetString()=="TV");
        LanObservationStore.Shared.Observe([new("192.0.2.230",originalDevice.Mac!,"fixture-tv","Synthetic category fixture",DateTimeOffset.UtcNow)],DateTimeOffset.UtcNow);
        var refreshed=await Observation();
        check("New observation retains manual category separately from automatic inference",
            refreshed.GetProperty("identity").GetProperty("deviceType").GetString()=="Streaming" &&
            refreshed.GetProperty("classification").GetProperty("deviceType").GetString()=="TV");
        check("Category never creates or changes binding",bindings.GetRawText()==(await Read("/v2/bindings")).GetRawText());
        var reopened=new PolicyApplicationService(new RuleStore("category-reopened"),new PolicyPersistence(policyFile));
        reopened.InitializeForStartup();
        check("Fresh Engine policy service restores manual category and entire policy from disk",
            JsonSerializer.Serialize(reopened.ReadFullPolicy().Policy)==JsonSerializer.Serialize(savedPolicy));
        using(var reset=await send("/v2/policy/replace","POST",admin,Body(policy.ReadFullPolicy(),""),true))
            check("Admin resets category to automatic through HTTPS",reset.IsSuccessStatusCode);
        var resetObservation=await Observation();
        var resetPolicy=(await Read("/v2/policy")).GetProperty("policy").Deserialize<FullDnsPolicy>(options)!;
        check("Reset clears user type without replacing automatic evidence",
            resetPolicy.Devices.Single(d=>d.DeviceId==id).Metadata!.Type=="" &&
            resetObservation.GetProperty("identity").GetProperty("deviceType").GetString()=="" &&
            resetObservation.GetProperty("classification").GetProperty("deviceType").GetString()=="TV");
        var resetReopened=new PolicyApplicationService(new RuleStore("category-reset-reopened"),new PolicyPersistence(policyFile));
        resetReopened.InitializeForStartup();
        check("Automatic reset persists on fresh Engine policy load",
            JsonSerializer.Serialize(resetReopened.ReadFullPolicy().Policy)==JsonSerializer.Serialize(resetPolicy));
    }
}
