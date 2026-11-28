using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using HostsGuardian.DnsEngine;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

if (args[0] == "--resume-wpf-fixture") { await WpfFixture.Resume(args[1]); return; }
if (args[0] == "--wpf-fixture") { await WpfFixture.Run(args[1]); return; }
if (args[0] == "--live-infrastructure-read")
{
    await LiveInfrastructureRead.Run(args[1], args.Skip(2).ToArray());
    return;
}
var output = Path.GetFullPath(args[0]); Directory.CreateDirectory(output);
var fixture = Path.Combine(output, "private-fixture-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(fixture);
if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(fixture, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var results = new List<object>();
void Check(string name, bool pass) { results.Add(new { name, pass }); File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true })); if (!pass) throw new InvalidOperationException(name); }
void Rejected(string name, Action run, int status) { try { run(); Check(name, false); } catch (AuthFailure f) { Check(name, f.Status == status); } }
var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
var clock = new Clock(); var storeFile = Path.Combine(fixture, "users.json");
using var users = new UserDirectory(storeFile, clock);
Check("No automatic accounts", !users.Initialized);
Rejected("Weak initial password rejected", () => users.InitializeAdmin("admin"), 400);
users.InitializeAdmin(password); Check("One initialized administrator only", users.Initialized);
Rejected("Bootstrap permanently closed", () => users.InitializeAdmin(password), 409);
Check("Store has Argon2id hash, no plaintext", File.ReadAllText(storeFile).Contains("argon2id") && !File.ReadAllText(storeFile).Contains(password));
var adminLogin = await users.Login("admin", password, default); var admin = users.Authenticate(adminLogin.SessionToken)!;
var device1 = Guid.NewGuid(); var device2 = Guid.NewGuid(); ISet<Guid> registered = new HashSet<Guid> { device1, device2 };
var op = users.Create(admin, "operator", UserRole.Operator, [device1], password, registered);
var obs = users.Create(admin, "observer", UserRole.Observer, [], password, registered);
Check("Accounts manually created by Admin API logic", users.List(admin).Length == 3);
Rejected("Last administrator cannot be disabled", () => users.Update(admin, admin.Id, admin.Version, UserRole.Admin, false, [], registered), 409);
Rejected("Last administrator cannot be demoted", () => users.Update(admin, admin.Id, admin.Version, UserRole.Observer, true, [], registered), 409);
Rejected("Unknown assignment rejected", () => users.Create(admin, "bad-user", UserRole.Operator, [Guid.NewGuid()], password, registered), 400);
var operatorLogin = await users.Login("operator", password, default); var operatorActor = users.Authenticate(operatorLogin.SessionToken)!;
var observerLogin = await users.Login("observer", password, default); var observerActor = users.Authenticate(observerLogin.SessionToken)!;
Rejected("Operator cannot enumerate accounts", () => users.List(operatorActor), 403);
Rejected("Observer cannot create accounts", () => users.Create(observerActor, "forbidden", UserRole.Admin, [], password, registered), 403);

var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)); var tokenFile = Path.Combine(fixture, "management-token"); File.WriteAllText(tokenFile, token);
using var key = RSA.Create(2048); var csr = new CertificateRequest("CN=rbac-tests", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback); csr.CertificateExtensions.Add(san.Build());
csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true)); csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
using var cert = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
var certFile = Path.Combine(fixture, "cert.pem"); var keyFile = Path.Combine(fixture, "key.pem"); File.WriteAllText(certFile, cert.ExportCertificatePem()); File.WriteAllText(keyFile, key.ExportPkcs8PrivateKeyPem());
var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
var config = new EngineConfig { ApiBindIp = "127.0.0.1", ApiPort = port, DnsListenPort = 15353, CredentialPath = tokenFile, CertificatePath = certFile, CertificateKeyPath = keyFile, PolicyFilePath = Path.Combine(fixture, "policy.json") };
var settings = EngineSettings.FromConfig(config); var rules = new RuleStore("rbac-tests");
await using var dns = new DnsProxyServer(rules, settings); var policy = new PolicyApplicationService(rules, new PolicyPersistence(config.PolicyFilePath), dns.PolicyState);
await using var api = new ApiServer(policy, settings, dns.RuntimeStatus, users: users)
    { Infrastructure = await InfrastructureFixture.CreateAsync() };
api.InitializePolicyForStartup();
var initial = policy.ReadFullPolicy(); Check("Fixture registration committed", policy.ReplaceFull(new(initial.Revision, initial.Policy with { Devices = [new(device1, "Assigned", null, "test", "manual"), new(device2, "Other", null, "test", "manual")] }, initial.InstanceId)).Success);
await api.StartAsync(); var pin = Convert.ToBase64String(cert.RawData);
using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false, ServerCertificateCustomValidationCallback = (_, c, _, e) => ManagementSecurity.ValidateCertificate(c, pin, e) }) { BaseAddress = new Uri($"https://127.0.0.1:{port}"), Timeout = TimeSpan.FromSeconds(10) };
async Task<HttpResponseMessage> Send(string path, string method, string? session, object? body = null, bool management = true)
{ using var request = new HttpRequestMessage(new(method), path); if (management) request.Headers.Authorization = new("Bearer", token); if (session != null) request.Headers.Add(UserDirectory.SessionHeader, session); if (body != null) request.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"); return await http.SendAsync(request); }
async Task<int> Status(string path, string method, string? session, object? body = null, bool management = true) { using var r = await Send(path, method, session, body, management); return (int)r.StatusCode; }
Check("Management bearer still mandatory", await Status("/v1/auth/session", "GET", adminLogin.SessionToken, management: false) == 401);
Check("Management bearer alone cannot bypass RBAC", await Status("/v2/policy", "GET", null) == 401);
Check("User input role cannot override identity", await Status("/v1/auth/login", "POST", null, new { username = "observer", password, role = "Admin" }) == 400);
using (var login = await Send("/v1/auth/login", "POST", null, new { username = "admin", password })) Check("Real pinned HTTPS login", login.IsSuccessStatusCode && login.Headers.CacheControl?.NoStore == true);
Check("Observer full policy read allowed", await Status("/v2/policy", "GET", observerLogin.SessionToken) == 200);
var discoveryPolicyBefore=JsonSerializer.Serialize(policy.ReadFullPolicy());
var discoveryBindingsBefore=JsonSerializer.Serialize(dns.RequestProcessor.Bindings.Read());
LanObservationStore.Shared.Observe([new("192.0.2.200","","fixture-printer","OBSERVED: isolated discovery fixture",DateTimeOffset.UtcNow)],DateTimeOffset.UtcNow);
foreach(var session in new[]{adminLogin.SessionToken,observerLogin.SessionToken})
{
    using var response=await Send("/v2/discovery","GET",session);using var body=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    var provisional=body.RootElement.EnumerateArray().Single(d=>d.GetProperty("evidence").EnumerateArray().Any(e=>e.GetProperty("address").GetString()=="192.0.2.200"));
    Check("Authorized HTTPS discovery retains observed hostname, unknown identity and inferred category "+(session==adminLogin.SessionToken?"Admin":"Observer"),
        response.IsSuccessStatusCode&&provisional.GetProperty("identity").GetProperty("state").GetString()=="Provisional"&&
        provisional.GetProperty("identity").GetProperty("observedHostname").GetString()=="fixture-printer"&&
        provisional.GetProperty("identity").GetProperty("deviceId").ValueKind==JsonValueKind.Null&&
        provisional.GetProperty("classification").GetProperty("deviceType").GetString()=="Printer"&&
        provisional.GetProperty("classification").GetProperty("ruleVersion").GetString()==FingerprintRuleProfile.Default.Version);
}
Check("Operator cannot read unscoped provisional discovery",await Status("/v2/discovery","GET",operatorLogin.SessionToken)==403);
Check("Discovery and classification do not mutate policy or bindings",discoveryPolicyBefore==JsonSerializer.Serialize(policy.ReadFullPolicy())&&discoveryBindingsBefore==JsonSerializer.Serialize(dns.RequestProcessor.Bindings.Read()));
Check("Infrastructure needs a session", await Status("/v3/infrastructure", "GET", null) == 401);
Check("Observer reads infrastructure while Operator remains device-scoped",
    await Status("/v3/infrastructure", "GET", observerLogin.SessionToken) == 200 &&
    await Status("/v3/infrastructure", "GET", operatorLogin.SessionToken) == 403);
using (var infrastructureResponse = await Send("/v3/infrastructure", "GET", adminLogin.SessionToken))
using (var infrastructureBody = JsonDocument.Parse(await infrastructureResponse.Content.ReadAsStringAsync()))
{
    var router = infrastructureBody.RootElement.GetProperty("nodes").EnumerateArray()
        .Single(n => n.GetProperty("address").GetString() == InfrastructureFixture.Gateway);
    Check("Real UDP router reply is exposed as an infrastructure capability through HTTPS",
        infrastructureResponse.IsSuccessStatusCode && router.GetProperty("capabilities").EnumerateArray()
            .Any(c => c.GetProperty("operation").GetString() == "DNS PTR" && c.GetProperty("state").GetString() == "Answered"));
}
using (var response = await Send("/v1/users", "GET", adminLogin.SessionToken)) { var raw = await response.Content.ReadAsStringAsync(); Check("Admin account list never exposes hashes or passwords", response.IsSuccessStatusCode && !raw.Contains("argon2id") && !raw.Contains("password", StringComparison.OrdinalIgnoreCase) && !raw.Contains("sessionToken")); }
using (var response = await Send("/v2/policy", "GET", operatorLogin.SessionToken)) { var raw = await response.Content.ReadAsStringAsync(); Check("Operator read excludes other device", response.IsSuccessStatusCode && raw.Contains(device1.ToString()) && !raw.Contains(device2.ToString())); }
Check("Observer cannot read credential records", await Status("/v1/users", "GET", observerLogin.SessionToken) == 403);
foreach (var path in new[] { "/v2/policy/replace", "/v2/bindings/replace", "/safe-mode/enter", "/v2/discovery/refresh", "/rules/blocked/add", "/v1/users", "/future/mutation" }) Check("Observer rejects mutation " + path, await Status(path, "POST", observerLogin.SessionToken, new { }) == 403);
foreach (var path in new[] { "/v2/policy/replace", "/v2/bindings/replace", "/safe-mode/enter", "/v2/discovery/refresh", "/rules/blocked/add" }) Check("Operator rejects unscoped mutation " + path, await Status(path, "POST", operatorLogin.SessionToken, new { }) == 403);
object DeviceRule(Guid id) { var read = policy.ReadFullPolicy(); return new { expectedInstanceId = read.InstanceId, expectedRevision = read.Revision, deviceId = id, domain = "example.invalid", state = "Block" }; }
Check("Operator cross-device mutation denied", await Status("/v1/access/device-rule", "POST", operatorLogin.SessionToken, DeviceRule(device2)) == 403);
Check("Operator assigned-device mutation allowed", await Status("/v1/access/device-rule", "POST", operatorLogin.SessionToken, DeviceRule(device1)) == 200);
Check("Policy audit identifies authenticated actor", policy.Audit.Read().Any(e => e.Operation == "PolicyCommit" && e.ActorEvidence.Contains("operator")));
Check("Observer scoped mutation denied", await Status("/v1/access/device-rule", "POST", observerLogin.SessionToken, DeviceRule(device1)) == 403);
Check("Other device and global policy retained", policy.ReadFullPolicy().Policy.Devices.Length == 2 && policy.ReadFullPolicy().Policy.Overrides.All(r => r.DeviceId == device1) && policy.ReadFullPolicy().Policy.GlobalBlockedDomains.Length == 0);
var revision = policy.ReadFullPolicy().Revision; Check("Operator global mutation denied", await Status("/v1/access/global-rule", "POST", operatorLogin.SessionToken, new { expectedInstanceId = "rbac-tests", expectedRevision = revision, domain = "example.invalid", blocked = true }) == 403);
await BlockListChecks.Run(policy, device1, device2, adminLogin.SessionToken, operatorLogin.SessionToken, observerLogin.SessionToken, (p,m,s,b,a) => Send(p,m,s,b,a), Check, fixture);
// Binding Automation: isolated Admin-confirmed MAC replacement through the existing HTTPS/CAS path.
var identityId=Guid.NewGuid();var identityRead=policy.ReadFullPolicy();
var identitySeed=identityRead.Policy with{SchemaVersion=4,Program=identityRead.Policy.Program ?? PolicyProgram.Empty,
    Devices=identityRead.Policy.Devices.Add(new(identityId,"Stable fixture","02:00:00:00:AA:01","fixture","Explicit test registration"))};
object IdentityBody(FullPolicyRead read,FullDnsPolicy candidate)=>new{expectedRevision=read.Revision,expectedInstanceId=read.InstanceId,policy=JsonSerializer.SerializeToNode(candidate,new JsonSerializerOptions(JsonSerializerDefaults.Web))};
Check("Identity fixture seeded through Admin CAS",await Status("/v2/policy/replace","POST",adminLogin.SessionToken,IdentityBody(identityRead,identitySeed))==200);
identityRead=policy.ReadFullPolicy();
var identityCandidate=IdentityReconciliation.ReplaceMac(identityRead.Policy,identityId,"02:00:00:00:AA:02",true,DateTimeOffset.UtcNow);
var identityBody=IdentityBody(identityRead,identityCandidate);
Check("Operator cannot replace MAC through full policy",await Status("/v2/policy/replace","POST",operatorLogin.SessionToken,identityBody)==403);
Check("Observer cannot replace MAC through full policy",await Status("/v2/policy/replace","POST",observerLogin.SessionToken,identityBody)==403);
Check("Bearer alone cannot replace MAC",await Status("/v2/policy/replace","POST",null,identityBody)==401);
var unknownBody=JsonSerializer.SerializeToNode(identityBody)!;unknownBody["policy"]!["futureIdentityAuthority"]="unknown";
Check("Unknown policy field on identity replacement rejected",await Status("/v2/policy/replace","POST",adminLogin.SessionToken,unknownBody)==400);
Check("Admin confirmed MAC replacement through pinned HTTPS",await Status("/v2/policy/replace","POST",adminLogin.SessionToken,identityBody)==200);
Check("Identity stale revision replay rejected",await Status("/v2/policy/replace","POST",adminLogin.SessionToken,identityBody)==409);
var identityProof=policy.ReadFullPolicy();var identityMember=identityProof.Policy.Devices.Single(d=>d.DeviceId==identityId);
Check("Identity readback preserves DeviceId and inactive previous MAC",identityMember.Mac=="02:00:00:00:AA:02" && identityMember.AcceptedNetworkIdentities?.Single().Mac=="02:00:00:00:AA:01");
var strippedIdentity=identityProof.Policy with{Devices=identityProof.Policy.Devices.Select(d=>d.DeviceId==identityId?d with{AcceptedNetworkIdentities=null}:d).ToImmutableArray()};
Check("Legacy client history removal rejected through HTTPS",await Status("/v2/policy/replace","POST",adminLogin.SessionToken,IdentityBody(identityProof,strippedIdentity))==409);
await CategoryChecks.Run(policy,identityId,adminLogin.SessionToken,operatorLogin.SessionToken,observerLogin.SessionToken,Send,Check,config.PolicyFilePath);
users.Update(admin, op.Id, op.Version, UserRole.Operator, true, [device2], registered);
Check("Assignment change revokes old session", await Status("/v2/policy", "GET", operatorLogin.SessionToken) == 401);
using (var discoveryResponse = await Send("/v2/discovery", "GET", adminLogin.SessionToken))
using (var discoveryBody = JsonDocument.Parse(await discoveryResponse.Content.ReadAsStringAsync()))
{
    var observed = discoveryBody.RootElement.EnumerateArray().Single(n => n.GetProperty("evidence").EnumerateArray()
        .Any(e => e.GetProperty("address").GetString() == InfrastructureFixture.Address));
    var source = observed.GetProperty("infrastructureHostnames").EnumerateArray().Single();
    Check("Router name reaches HTTPS as a timestamped observation, never a registration",
        source.GetProperty("hostname").GetString() == InfrastructureFixture.Hostname &&
        source.GetProperty("dnsTtlSeconds").GetUInt32() == 60 &&
        observed.GetProperty("identity").GetProperty("deviceId").ValueKind == JsonValueKind.Null);
    var read = policy.ReadFullPolicy();
    var target = observed.GetProperty("observationDeviceId").GetGuid();
    var request = new { expectedRevision = read.Revision, expectedInstanceId = read.InstanceId, targetKind = "observation",
        targetId = target, name = "Lenovo", expectedMac = InfrastructureFixture.Mac };
    Check("Observer cannot save a name", await Status("/v3/device-name", "POST", observerLogin.SessionToken, request) == 403);
    Check("Changed target MAC prevents registration", await Status("/v3/device-name", "POST", adminLogin.SessionToken,
        request with { expectedMac = "02:AA:00:00:00:21" }) == 409);
    using var saving = await Send("/v3/device-name", "POST", adminLogin.SessionToken, request);
    var after = policy.ReadFullPolicy();
    var registration = after.Policy.Devices.Single(d => d.Mac == InfrastructureFixture.Mac);
    Check("The name and MAC survive independent policy reload with no binding or rule changes",
        saving.IsSuccessStatusCode && registration.Name == "Lenovo" &&
        new PolicyPersistence(config.PolicyFilePath).Load().Policy?.Policy?.Devices.Contains(registration) == true &&
        after.Policy.Overrides.SequenceEqual(read.Policy.Overrides) && after.Policy.GlobalBlockedDomains.SequenceEqual(read.Policy.GlobalBlockedDomains) &&
        dns.RequestProcessor.Bindings.Read().Observations.All(b => b.DeviceId != registration.DeviceId));
    Check("Stale registration CAS is rejected", await Status("/v3/device-name", "POST", adminLogin.SessionToken, request) == 409);
}
var reset = users.BeginReset(admin, obs.Id); Check("Password reset revokes sessions immediately", users.Authenticate(observerLogin.SessionToken) == null);
users.CompleteReset(reset, password + "-replacement"); Rejected("Reset is single use", () => users.CompleteReset(reset, password), 401);
Check("Logout invalidates token", await Status("/v1/auth/logout", "POST", adminLogin.SessionToken) == 204 && users.Authenticate(adminLogin.SessionToken) == null);
clock.Advance(TimeSpan.FromMinutes(1)); var fresh = await users.Login("admin", password, default); clock.Advance(TimeSpan.FromSeconds(901)); Check("Server monotonic session expiry", users.Authenticate(fresh.SessionToken) == null);
for (int i = 0; i < 5; i++) { try { await users.Login("missing-user", password, default); } catch (AuthFailure) { } }
try { await users.Login("admin", password, default); Check("Rate limit", false); } catch (AuthFailure f) { Check("Rate limit", f.Status == 429); }
clock.Advance(TimeSpan.FromMinutes(1)); var recovered = await users.Login("admin", password, default); Check("Rate limit recovers", users.Authenticate(recovered.SessionToken) != null);
var refreshedAdmin = users.Authenticate(recovered.SessionToken)!;
var currentOperator = users.List(refreshedAdmin).Single(u => u.Id == op.Id);
users.Update(refreshedAdmin, op.Id, currentOperator.Version, UserRole.Operator, false, [device2], registered);
try { await users.Login("operator", password, default); Check("Disabled user rejected", false); } catch(AuthFailure f) { Check("Disabled user rejected", f.Status == 401); }
Rejected("Stale user version rejected", () => users.Update(refreshedAdmin, op.Id, currentOperator.Version, UserRole.Observer, true, [], registered), 409);
var disabledReset=users.BeginReset(refreshedAdmin,op.Id);users.CompleteReset(disabledReset,password+"-disabled-reset");
Check("Password reset never re-enables a disabled account", !users.List(refreshedAdmin).Single(u=>u.Id==op.Id).Enabled);
await api.DisposeAsync(); users.Dispose();
await using (var required = new ApiServer(policy, settings, dns.RuntimeStatus, userAuthorizationRequired: true))
{
    var retained = policy.ReadFullPolicy();
    try { await required.StartAsync(); Check("Missing user store cannot enable legacy bearer-only API", false); }
    catch (InvalidOperationException) { Check("Missing user store closes management and retains policy", !required.IsRunning && policy.ReadFullPolicy() == retained); }
}
using (var reopened = new UserDirectory(storeFile, clock))
{
    var session = await reopened.Login("admin", password, default); var principal = reopened.Authenticate(session.SessionToken)!;
    var retained = reopened.List(principal).Single(u => u.Id == op.Id);
    Check("Accounts and assignment persist across restart", !retained.Enabled && retained.Role == "Operator" && retained.Devices.SequenceEqual(new[]{device2}));
    Check("Server restart invalidates earlier sessions", reopened.Authenticate(recovered.SessionToken) == null);
    Rejected("Restart does not reopen initialization", () => reopened.InitializeAdmin(password), 409);
}
Check("No passwords or tokens in public result file", !File.ReadAllText(Path.Combine(output, "results.json")).Contains(password) && !File.ReadAllText(Path.Combine(output, "results.json")).Contains(token));
Console.WriteLine($"RBAC: {results.Count} PASS");

sealed class Clock : TimeProvider { long ticks; public override long TimestampFrequency => TimeSpan.TicksPerSecond; public override long GetTimestamp() => ticks; public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddTicks(ticks); public void Advance(TimeSpan value) => ticks += value.Ticks; }
