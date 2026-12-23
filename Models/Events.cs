using System.Text.Json.Serialization;

namespace Sherrif.Models;

/// <summary>Base type for everything an <c>IEventSource</c> can emit.</summary>
public abstract record SherrifEvent;

/// <summary>A process was observed (new PID, or re-polled).</summary>
public sealed record ProcessEvent(
    int Pid,
    int Ppid,
    string ParentName,
    string Name,
    string Path,
    string Cwd,
    int Uid,
    string Args,
    DateTime FirstSeenUtc) : SherrifEvent;

/// <summary>A watched file changed. <paramref name="Mask"/> is e.g. "CREATE", "MODIFY", "ATTRIB", "MOVED_TO".</summary>
public sealed record FileEvent(
    string Path,
    string Mask,
    int? Pid,
    int? Uid) : SherrifEvent;

/// <summary>A network socket was observed (new connection or state change).</summary>
public sealed record NetEvent(
    int? Pid,
    string LocalAddr,
    string RemoteAddr,
    int RemotePort,
    string State,
    DateTime FirstSeenUtc,
    string? ProcessPath = null) : SherrifEvent;

/// <summary>Raised by the BehaviorEngine when a rule fires.</summary>
public sealed record Alert(
    string RuleName,
    [property: JsonConverter(typeof(JsonStringEnumConverter<Severity>))] Severity Severity,
    string Description,
    DateTime RaisedUtc,
    string Detail);
