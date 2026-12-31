using System.Globalization;
using System.Text;
using System.Text.Json;
using Ship.Channel;
using Ship.Portal.BotCheck;

namespace Ship.Portal.Metrics;

/// <summary>
/// What the portal counts for <c>/metrics</c>, from the broker answers it sees (<see cref="Broker.BrokerHub"/>) and its own
/// bot check. Every label value comes from a fixed list here, never from a request: no usernames, addresses, operations
/// beyond the ones named, or error codes, so the number of series never grows.
/// </summary>
internal sealed class PortalMetrics
{
    public static readonly string[] SignInMethods = ["password", "entra", "authenticator"];
    public static readonly string[] RecoveryMethods = ["email_code", "push_code", "questions", "authenticator"];

    /// <summary>
    /// success: done; next_step: right so far, another step follows (a second sign-in step, another recovery proof); refused:
    /// the broker said no (wrong password, wrong code, not allowed); throttled: too many tries; error: no answer, a broker error, or
    /// the broker couldn't check or finish it (Microsoft's signing keys, a stored authenticator, the password rules, mail).
    /// </summary>
    public static readonly string[] Outcomes = ["success", "next_step", "refused", "throttled", "error"];

    public static readonly string[] BotCheckResults = ["solved", "refused"];

    /// <summary>Round trip buckets, in seconds.</summary>
    public static readonly double[] LatencyBuckets = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30];

    private static readonly BotCheckPurpose[] BotCheckForms = Enum.GetValues<BotCheckPurpose>();

    private readonly Lock _gate = new();
    private readonly long[,] _signIns = new long[SignInMethods.Length, Outcomes.Length];
    private readonly long[,] _recoveries = new long[RecoveryMethods.Length, Outcomes.Length];
    private readonly long[] _resets = new long[Outcomes.Length];
    private readonly long[] _registrations = new long[Outcomes.Length];
    private readonly long[,] _botChecks = new long[BotCheckForms.Length, BotCheckResults.Length];
    private readonly long[] _latency = new long[LatencyBuckets.Length + 1];
    private double _latencySum;
    private long _unanswered;

    /// <summary>One request to the broker and its answer (null when none came: not connected, or no answer in time).</summary>
    public void BrokerCall(string operation, object? payload, BrokerResponse? response, TimeSpan elapsed)
    {
        lock (_gate)
        {
            if (response is null)
            {
                _unanswered++;
            }
            else
            {
                var seconds = Math.Max(0, elapsed.TotalSeconds);
                var bucket = Array.FindIndex(LatencyBuckets, limit => seconds <= limit);
                _latency[bucket < 0 ? LatencyBuckets.Length : bucket]++;
                _latencySum += seconds;
            }

            switch (operation)
            {
                case BrokerOperations.SignInWithPassword:
                    _signIns[0, Outcome(response, SignInIncomplete)]++;
                    break;
                case EntraOperations.SignIn:
                    _signIns[1, Outcome(response, SignInIncomplete)]++;
                    break;
                case AuthenticatorOperations.SignInVerify:
                case PasskeyOperations.SignInVerify:
                    _signIns[2, Outcome(response, SignInIncomplete)]++;
                    break;
                case AuthenticatorOperations.SignInSetup:
                    // The setup to scan, never a ticket: the sign-in finishes with SignInVerify.
                    _signIns[2, response is { Success: true } ? 1 : Outcome(response, null)]++;
                    break;
                case RecoveryOperations.Verify:
                    _recoveries[payload is RecoveryVerifyRequest { Via: RecoveryCodeVia.Push } ? 1 : 0, Outcome(response, NoResetTokenYet)]++;
                    break;
                case RecoveryOperations.Answer:
                    _recoveries[2, Outcome(response, NoResetTokenYet)]++;
                    break;
                case RecoveryOperations.Authenticator:
                    _recoveries[3, Outcome(response, NoResetTokenYet)]++;
                    break;
                case RecoveryOperations.Reset:
                    _resets[Outcome(response, null)]++;
                    break;
                case RegistrationOperations.Register:
                    _registrations[Outcome(response, null)]++;
                    break;
            }
        }
    }

    /// <summary>A bot check proof the portal checked: solved, or refused (missing, wrong, expired, used before).</summary>
    public void BotCheck(BotCheckPurpose form, bool solved)
    {
        var index = Array.IndexOf(BotCheckForms, form);
        if (index < 0)
        {
            return;
        }

        lock (_gate)
        {
            _botChecks[index, solved ? 0 : 1]++;
        }
    }

    /// <summary>Everything in Prometheus' text format (version 0.0.4).</summary>
    public string Render(bool brokerConnected, int activeSessions, BrokerCounters? broker)
    {
        var text = new StringBuilder(8 * 1024);
        lock (_gate)
        {
            Header(text, "ship_sign_ins_total", "counter", "Sign-ins the portal saw the broker answer, by method and outcome.");
            for (var method = 0; method < SignInMethods.Length; method++)
            {
                for (var outcome = 0; outcome < Outcomes.Length; outcome++)
                {
                    Line(text, "ship_sign_ins_total", $"method=\"{SignInMethods[method]}\",outcome=\"{Outcomes[outcome]}\"", _signIns[method, outcome]);
                }
            }

            Header(text, "ship_recoveries_total", "counter", "Forgotten password proofs (a code, security answers, an authenticator code), by method and outcome.");
            for (var method = 0; method < RecoveryMethods.Length; method++)
            {
                for (var outcome = 0; outcome < Outcomes.Length; outcome++)
                {
                    Line(text, "ship_recoveries_total", $"method=\"{RecoveryMethods[method]}\",outcome=\"{Outcomes[outcome]}\"", _recoveries[method, outcome]);
                }
            }

            Header(text, "ship_recovery_resets_total", "counter", "New passwords set after a forgotten password, by outcome.");
            ByOutcome(text, "ship_recovery_resets_total", _resets);
            Header(text, "ship_registrations_total", "counter", "Self-registrations, by outcome.");
            ByOutcome(text, "ship_registrations_total", _registrations);

            Header(text, "ship_bot_checks_total", "counter", "Bot check proofs the portal checked, by form and result.");
            for (var form = 0; form < BotCheckForms.Length; form++)
            {
                for (var result = 0; result < BotCheckResults.Length; result++)
                {
                    Line(text, "ship_bot_checks_total", $"form=\"{FormName(BotCheckForms[form])}\",result=\"{BotCheckResults[result]}\"", _botChecks[form, result]);
                }
            }

            Header(text, "ship_broker_request_duration_seconds", "histogram", "How long the broker took to answer the portal's requests.");
            long cumulative = 0;
            for (var bucket = 0; bucket < LatencyBuckets.Length; bucket++)
            {
                cumulative += _latency[bucket];
                Line(text, "ship_broker_request_duration_seconds_bucket", $"le=\"{Number(LatencyBuckets[bucket])}\"", cumulative);
            }

            cumulative += _latency[LatencyBuckets.Length];
            Line(text, "ship_broker_request_duration_seconds_bucket", "le=\"+Inf\"", cumulative);
            text.Append("ship_broker_request_duration_seconds_sum ").Append(Number(_latencySum)).Append('\n');
            Line(text, "ship_broker_request_duration_seconds_count", null, cumulative);

            Header(text, "ship_broker_requests_unanswered_total", "counter", "Requests the broker didn't answer: not connected, or no answer in time.");
            Line(text, "ship_broker_requests_unanswered_total", null, _unanswered);
        }

        Header(text, "ship_broker_connected", "gauge", "1 while a broker (or direct LDAP mode) serves the portal.");
        Line(text, "ship_broker_connected", null, brokerConnected ? 1 : 0);
        Header(text, "ship_active_sessions", "gauge", "Signed-in sessions used within the idle timeout.");
        Line(text, "ship_active_sessions", null, activeSessions);

        Header(text, "ship_broker_counters_available", "gauge", "1 when the broker answered with its own counts (mail, push, audit forwarding).");
        Line(text, "ship_broker_counters_available", null, broker is null ? 0 : 1);
        if (broker is not null)
        {
            Header(text, "ship_mail_sends_total", "counter", "Emails the broker sent, by outcome, since it started.");
            Line(text, "ship_mail_sends_total", "outcome=\"success\"", broker.MailSent);
            Line(text, "ship_mail_sends_total", "outcome=\"failure\"", broker.MailFailed);
            Header(text, "ship_push_sends_total", "counter", "Push messages the broker sent, by outcome, since it started.");
            Line(text, "ship_push_sends_total", "outcome=\"success\"", broker.PushSent);
            Line(text, "ship_push_sends_total", "outcome=\"failure\"", broker.PushFailed);
            Header(text, "ship_audit_events_forwarded_total", "counter", "Audit events the broker sent to syslog since it started.");
            Line(text, "ship_audit_events_forwarded_total", null, broker.AuditForwarded);
            Header(text, "ship_audit_events_dropped_total", "counter", "Audit events the broker dropped because the syslog queue was full, since it started.");
            Line(text, "ship_audit_events_dropped_total", null, broker.AuditDropped);
        }

        return text.ToString();
    }

    internal static string FormName(BotCheckPurpose form) => form switch
    {
        BotCheckPurpose.SignIn => "sign_in",
        BotCheckPurpose.Registration => "registration",
        BotCheckPurpose.Recovery => "recovery",
        _ => "other",
    };

    // The index in Outcomes. incomplete says whether a successful answer still needs another step.
    private static int Outcome(BrokerResponse? response, Func<JsonElement, bool>? incomplete)
    {
        if (response is null)
        {
            return 4;
        }

        if (response.Success)
        {
            return incomplete is not null && response.Payload is { ValueKind: JsonValueKind.Object } payload && incomplete(payload) ? 1 : 0;
        }

        return response.ErrorCode switch
        {
            BrokerErrorCodes.Throttled or RegistrationErrorCodes.RateLimited => 3,
            null or BrokerErrorCodes.Unavailable or BrokerErrorCodes.BrokerError or BrokerErrorCodes.Busy or BrokerErrorCodes.UnknownOperation
                or BrokerErrorCodes.InvalidRequest or BrokerErrorCodes.Rejected => 4,
            // The broker couldn't check or finish it, whoever asked: a system failure, not a refusal.
            EntraErrorCodes.KeysUnavailable or AuthenticatorErrorCodes.NotSaved or AuthenticatorErrorCodes.Unavailable
                or PasswordQualityErrorCodes.RulesUnavailable or RecoveryErrorCodes.Unavailable or ContactVerificationErrorCodes.Unavailable => 4,
            _ => 2,
        };
    }

    // A sign-in answer that asks for a code from the authenticator app (or to set one up) rather than issuing a ticket.
    private static bool SignInIncomplete(JsonElement payload) =>
        payload.TryGetProperty("secondFactor", out var second) && second.ValueKind != JsonValueKind.Null;

    // A recovery proof that was right but isn't enough yet: no reset token.
    private static bool NoResetTokenYet(JsonElement payload) =>
        !payload.TryGetProperty("resetToken", out var token) || token.ValueKind != JsonValueKind.String;

    // Resets and registrations are one step: no next_step.
    private static void ByOutcome(StringBuilder text, string name, long[] counts)
    {
        for (var outcome = 0; outcome < Outcomes.Length; outcome++)
        {
            if (outcome != 1)
            {
                Line(text, name, $"outcome=\"{Outcomes[outcome]}\"", counts[outcome]);
            }
        }
    }

    private static void Header(StringBuilder text, string name, string type, string help) =>
        text.Append("# HELP ").Append(name).Append(' ').Append(help).Append('\n').Append("# TYPE ").Append(name).Append(' ').Append(type).Append('\n');

    private static void Line(StringBuilder text, string name, string? labels, long value)
    {
        text.Append(name);
        if (labels is not null)
        {
            text.Append('{').Append(labels).Append('}');
        }

        text.Append(' ').Append(value.ToString(CultureInfo.InvariantCulture)).Append('\n');
    }

    private static string Number(double value) => value.ToString("R", CultureInfo.InvariantCulture);
}
