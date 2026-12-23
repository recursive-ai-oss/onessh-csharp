using System.Collections;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;

namespace RecursiveAI.OneSsh.Hosting;

// A structured entry with any number of values; LoggerMessage.Define stops at six. The template's {Names} take the values in order.
internal sealed class LogEntry(string template, object?[] values) : IReadOnlyList<KeyValuePair<string, object?>>
{
    private readonly string[] _names = Names(template);

    public static void Write(ILogger logger, LogLevel level, EventId id, string template, params object?[] values)
    {
        if (logger.IsEnabled(level))
        {
            logger.Log(level, id, new LogEntry(template, values), null, static (entry, _) => entry.ToString());
        }
    }

    public int Count => _names.Length + 1;

    // Providers expect the template last, under this name.
    public KeyValuePair<string, object?> this[int index] => index == _names.Length
        ? new("{OriginalFormat}", template)
        : new(_names[index], values[index]);

    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()
    {
        for (int i = 0; i < Count; i++)
        {
            yield return this[i];
        }
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public override string ToString()
    {
        var text = new StringBuilder();
        int from = 0;
        for (int i = 0; i < _names.Length; i++)
        {
            int open = template.IndexOf('{', from);
            string value = string.Create(CultureInfo.InvariantCulture, $"{values[i]}");
            text.Append(template, from, open - from).Append(value.Length == 0 ? "-" : value);
            from = template.IndexOf('}', open) + 1;
        }

        return text.Append(template, from, template.Length - from).ToString();
    }

    private static string[] Names(string template)
    {
        var names = new List<string>();
        for (int open = template.IndexOf('{', StringComparison.Ordinal); open >= 0; open = template.IndexOf('{', open + 1))
        {
            names.Add(template[(open + 1)..template.IndexOf('}', open)]);
        }

        return [.. names];
    }
}
