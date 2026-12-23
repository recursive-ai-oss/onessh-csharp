namespace RecursiveAI.OneSsh;

/// <summary>How long channels of one type may carry nothing before this side closes them, as ssh_config(5)
/// <c>ChannelTimeout</c>. Data in either direction, standard error included, starts the time again.</summary>
/// <param name="ChannelType">A channel type, with <c>*</c> and <c>?</c> as wildcards: <c>session</c>, <c>session:shell</c>,
/// <c>session:command</c>, <c>session:subsystem:</c><i>name</i>, <c>direct-tcpip</c>, <c>direct-streamlocal@openssh.com</c>,
/// <c>forwarded-tcpip</c>, <c>forwarded-streamlocal@openssh.com</c>, <c>x11-connection</c>, <c>agent-connection</c>; or
/// <c>global</c>, which no wildcard matches, for all open channels taken together. A session is matched as <c>session</c> when
/// it opens, and again with what it runs, where an entry matches that.</param>
/// <param name="Idle">The time; zero sets no limit, and stops later entries from setting one.</param>
public sealed record SshChannelTimeout(string ChannelType, TimeSpan Idle);
