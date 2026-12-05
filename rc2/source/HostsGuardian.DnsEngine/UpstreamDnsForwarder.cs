using System.Net;
using System.Net.Sockets;

namespace HostsGuardian.DnsEngine;

public enum UpstreamOutcome
{
    Response, Timeout, Cancelled, TransportFailure, InvalidResponse,
    Exhausted, Truncated, ServerFailure
}

public sealed record UpstreamResult(
    UpstreamOutcome Outcome, byte[]? Response = null, int Attempts = 0,
    bool UsedFallback = false, UpstreamOutcome? LastFailure = null);

/// <summary>Bounded upstream attempts with same-endpoint TCP recovery on correlated UDP truncation.</summary>
public sealed class UpstreamDnsForwarder
{
    private readonly DnsTelemetry? _telemetry;
    private readonly IPEndPoint _primary;
    private readonly IPEndPoint? _fallback;
    private readonly int _timeoutMs;
    private readonly int _attemptsPerEndpoint;
    private readonly UpstreamRuntimeState _state;
    private readonly BoundedEventLog _log = new();
    private readonly Func<byte[], IPEndPoint, CancellationToken, Task<UpstreamResult>> _attempt;

    public UpstreamDnsForwarder(EngineSettings settings, UpstreamRuntimeState? state = null)
        : this(settings, state, null) { }

    internal UpstreamDnsForwarder(EngineSettings settings, UpstreamRuntimeState? state,
        Func<byte[], IPEndPoint, CancellationToken, Task<UpstreamResult>>? attempt, DnsTelemetry? telemetry = null)
    {
        _telemetry = telemetry;
        _primary = new IPEndPoint(settings.UpstreamAddress, settings.UpstreamPort);
        _fallback = settings.FallbackEndpoint == null ? null
            : new IPEndPoint(settings.FallbackEndpoint.Address, settings.FallbackEndpoint.Port);
        _timeoutMs = settings.UpstreamTimeoutMs;
        _attemptsPerEndpoint = settings.UpstreamRetryCount + 1;
        _state = state ?? new UpstreamRuntimeState();
        _attempt = attempt ?? AttemptAsync;
    }

    public async Task<UpstreamResult> ForwardAsync(byte[] request, CancellationToken cancellationToken)
    {
        var endpoints = _fallback == null ? new[] { _primary } : new[] { _primary, _fallback };
        var attempts = 0;
        var usedFallback = false;
        UpstreamResult last = new(UpstreamOutcome.Timeout);
        foreach (var endpoint in endpoints)
        {
            for (var attempt = 0; attempt < _attemptsPerEndpoint; attempt++)
            {
                if (cancellationToken.IsCancellationRequested)
                    return new UpstreamResult(UpstreamOutcome.Cancelled, Attempts: attempts, UsedFallback: usedFallback);
                usedFallback = endpoint != _primary;
                if (usedFallback) _log.Warning("Upstream", "Configured fallback activated");
                attempts++;
                var started = System.Diagnostics.Stopwatch.GetTimestamp();
                last = await _attempt(request, endpoint, cancellationToken).ConfigureAwait(false);
                _telemetry?.Attempt(usedFallback ? 1 : 0, last.Outcome, System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds, attempts > 1, usedFallback);
                if (last.Outcome == UpstreamOutcome.Cancelled)
                    return last with { Attempts = attempts, UsedFallback = usedFallback };
                if (last.Outcome == UpstreamOutcome.Response)
                    return Complete(last with { Attempts = attempts, UsedFallback = usedFallback });
                _log.Warning("Upstream", last.Outcome.ToString());
                // A datagram too large for UDP cannot succeed at another endpoint.
                if (request.Length > 65507)
                    return Complete(last with { Attempts = attempts, UsedFallback = usedFallback });
            }
        }
        var outcome = attempts > 1 ? UpstreamOutcome.Exhausted : last.Outcome;
        return Complete(new UpstreamResult(outcome, Attempts: attempts,
            UsedFallback: usedFallback, LastFailure: last.Outcome));
    }

    private UpstreamResult Complete(UpstreamResult result)
    {
        _state.Record(result);
        if (result.Outcome is UpstreamOutcome.Exhausted or UpstreamOutcome.Truncated)
            _log.Warning("Upstream", result.Outcome.ToString());
        return result;
    }

    private async Task<UpstreamResult> AttemptAsync(byte[] request, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeoutMs);
        var udp = await AttemptUdpAsync(request, endpoint, deadline.Token, cancellationToken).ConfigureAwait(false);
        if (udp.Outcome != UpstreamOutcome.Truncated) return udp;

        _telemetry?.UpstreamUdpTruncated();
        if (cancellationToken.IsCancellationRequested) return new(UpstreamOutcome.Cancelled);
        _telemetry?.BeginUpstreamTcpRecovery();
        var outcome = UpstreamOutcome.TransportFailure;
        try
        {
            var tcp = await AttemptTcpAsync(request, endpoint, deadline.Token, cancellationToken).ConfigureAwait(false);
            outcome = tcp.Outcome;
            return tcp;
        }
        finally { _telemetry?.EndUpstreamTcpRecovery(outcome); }
    }

    private async Task<UpstreamResult> AttemptUdpAsync(byte[] request, IPEndPoint endpoint,
        CancellationToken deadline, CancellationToken cancellationToken)
    {
        if (request.Length > 65507) return new(UpstreamOutcome.TransportFailure);
        var invalidPackets = 0;
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            await socket.SendAsync(request.AsMemory(), endpoint, deadline).ConfigureAwait(false);
            while (true)
            {
                var response = await socket.ReceiveAsync(deadline).ConfigureAwait(false);
                deadline.ThrowIfCancellationRequested();
                if (!response.RemoteEndPoint.Equals(endpoint) ||
                    !DnsProtocol.IsMatchingResponse(request, response.Buffer))
                {
                    _log.Warning("Upstream", "InvalidResponse");
                    if (++invalidPackets >= 8) return new UpstreamResult(UpstreamOutcome.InvalidResponse);
                    continue;
                }
                if ((response.Buffer[2] & 2) != 0)
                    return new UpstreamResult(UpstreamOutcome.Truncated);
                return ClassifyResponse(response.Buffer);
            }
        }
        catch (OperationCanceledException)
        {
            return new UpstreamResult(cancellationToken.IsCancellationRequested
                ? UpstreamOutcome.Cancelled : invalidPackets > 0 ? UpstreamOutcome.InvalidResponse : UpstreamOutcome.Timeout);
        }
        catch (SocketException) { return new UpstreamResult(UpstreamOutcome.TransportFailure); }
    }

    private static async Task<UpstreamResult> AttemptTcpAsync(byte[] request, IPEndPoint endpoint,
        CancellationToken deadline, CancellationToken cancellationToken)
    {
        try
        {
            using var client = new TcpClient(endpoint.AddressFamily);
            await client.ConnectAsync(endpoint.Address, endpoint.Port, deadline).ConfigureAwait(false);
            using var stream = client.GetStream();
            await TcpDnsFraming.WriteAsync(stream, request, deadline).ConfigureAwait(false);
            var response = await TcpDnsFraming.ReadAsync(stream, deadline).ConfigureAwait(false);
            deadline.ThrowIfCancellationRequested();
            if (response is null || (response[2] & 2) != 0 || !DnsProtocol.IsMatchingResponse(request, response))
                return new(UpstreamOutcome.InvalidResponse);
            return ClassifyResponse(response);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        { return new(cancellationToken.IsCancellationRequested ? UpstreamOutcome.Cancelled : UpstreamOutcome.Timeout); }
        catch (Exception exception) when (exception is InvalidDataException or EndOfStreamException)
        { return new(UpstreamOutcome.InvalidResponse); }
        catch (Exception exception) when (exception is SocketException or IOException)
        { return new(UpstreamOutcome.TransportFailure); }
    }

    private static UpstreamResult ClassifyResponse(byte[] response) => (response[3] & 15) == 2
        ? new(UpstreamOutcome.ServerFailure)
        : new(UpstreamOutcome.Response, response);
}
