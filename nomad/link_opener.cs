// NOMAD's telnet link opener: what Windows runs for a telnet:// link (an EVE-NG console clicked in a browser) once
// NOMAD has telnet links. The packaged NOMAD unpacks itself (seconds) before it can do anything; this starts at once.
//
// Started as:  nomad-link.exe "<NOMAD's exe>" --open-url "<link>"
//
// With NOMAD open, it hands the link over NOMAD's one-copy-per-account pipe, as a second NOMAD would: "open <link>",
// then "show". Otherwise, it starts NOMAD's exe with --open-url and the link. NOMAD checks the link itself either way;
// a link with anything odd in it goes to a new NOMAD, which says what's wrong with it.
//
// Built by link_opener.py with the C# compiler .NET Framework puts on every Windows (C# 5: no $"" strings).
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

static class NomadLinkOpener
{
    const string AppName = "NOMAD";
    const string OpenUrlFlag = "--open-url";
    const int MaxLink = 300;  // console_links.MAX_LINK
    const int ConnectMilliseconds = 500;  // single_instance.CONNECT_MILLISECONDS
    const int AsfwAny = -1;
    const int ErrorFileNotFound = 2;
    const uint MbIconWarning = 0x30;

    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr window, string text, string caption, uint type);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WaitNamedPipeW(string name, uint milliseconds);

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length != 3 || args[1] != OpenUrlFlag)
        {
            Warn("This is NOMAD's telnet link opener. Windows starts it for telnet:// links; it isn't opened by itself.");
            return 2;
        }
        string nomad = args[0];
        string link = args[2];
        if (Plain(link) && HandOver(link))
            return 0;
        return Start(nomad, link);
    }

    // single_instance.server_name(): "NOMAD-<domain>-<user>", anything but letters, digits, _ . - made _
    // (one _ for each character, as Python counts them: a surrogate pair is one)
    static string ServerName()
    {
        string account = (Environment.GetEnvironmentVariable("USERDOMAIN") ?? "") + "-" +
                         (Environment.GetEnvironmentVariable("USERNAME") ?? "");
        StringBuilder name = new StringBuilder(AppName + "-");
        for (int i = 0; i < account.Length; i++)
        {
            char c = account[i];
            bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                         c == '_' || c == '.' || c == '-';
            name.Append(plain ? c : '_');
            if (char.IsHighSurrogate(c) && i + 1 < account.Length && char.IsLowSurrogate(account[i + 1]))
                i++;
        }
        return name.ToString();
    }

    // Safe to put on the pipe as one line: a telnet:// link of printable ASCII, no spaces or quotes
    static bool Plain(string link)
    {
        if (link.Length == 0 || link.Length > MaxLink)
            return false;
        if (!link.StartsWith("telnet://", StringComparison.OrdinalIgnoreCase))
            return false;
        foreach (char c in link)
            if (c <= ' ' || c > '~' || c == '"')
                return false;
        return true;
    }

    // Give the link to the NOMAD already open. False when none is (or it can't be reached).
    static bool HandOver(string link)
    {
        string name = ServerName();
        if (!WaitNamedPipeW(@"\\.\pipe\" + name, ConnectMilliseconds) &&
            Marshal.GetLastWin32Error() == ErrorFileNotFound)
            return false;  // No NOMAD open: don't wait out the timeout
        try
        {
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut))
            {
                pipe.Connect(ConnectMilliseconds);
                AllowSetForegroundWindow(AsfwAny);  // Windows lets only the program just started take the front
                byte[] message = Encoding.ASCII.GetBytes("open " + link + "\nshow\n");
                pipe.Write(message, 0, message.Length);
                pipe.Flush();
                pipe.WaitForPipeDrain();
            }
            return true;
        }
        catch (TimeoutException) { return false; }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    static int Start(string nomad, string link)
    {
        if (!File.Exists(nomad))
        {
            Warn("NOMAD isn't at " + nomad + " any more, so it can't open " + Shorten(link) + ".\n\n" +
                 "Start NOMAD once from where it is now, and telnet links open in it again.");
            return 1;
        }
        try
        {
            AllowSetForegroundWindow(AsfwAny);
            ProcessStartInfo start = new ProcessStartInfo(nomad, OpenUrlFlag + " " + Quote(link));
            start.UseShellExecute = false;
            Process.Start(start).Dispose();
            return 0;
        }
        catch (Exception error)
        {
            Warn("Couldn't start NOMAD (" + nomad + ") for " + Shorten(link) + ":\n\n" + error.Message);
            return 1;
        }
    }

    // One command-line argument, read back exactly by the C runtime (CommandLineToArgvW's rules)
    static string Quote(string argument)
    {
        StringBuilder quoted = new StringBuilder("\"");
        int backslashes = 0;
        foreach (char c in argument)
        {
            if (c == '\\')
            {
                backslashes++;
                continue;
            }
            quoted.Append('\\', c == '"' ? backslashes * 2 + 1 : backslashes);
            backslashes = 0;
            quoted.Append(c);
        }
        quoted.Append('\\', backslashes * 2);
        return quoted.Append('"').ToString();
    }

    static string Shorten(string link)
    {
        return link.Length > 80 ? link.Substring(0, 80) + "..." : link;
    }

    static void Warn(string text)
    {
        MessageBoxW(IntPtr.Zero, text, AppName, MbIconWarning);
    }
}
