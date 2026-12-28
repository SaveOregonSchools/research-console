// Tiny test-only host for two exact commands. No installer, CLI or service-control interface.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.RegularExpressions;

sealed class TestService : ServiceBase
{
    readonly string root;
    readonly string role;
    static IntPtr job;
    Process worker;

    void Stage(string name)
    {
        File.WriteAllText(Path.Combine(root, role, "temp", "phase"), name);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll")]
    static extern bool SetInformationJobObject(IntPtr handle, int kind, byte[] data, uint length);
    [DllImport("kernel32.dll")]
    static extern bool AssignProcessToJobObject(IntPtr handle, IntPtr process);

    TestService(string folder, string identity, string name)
    {
        root = folder;
        role = identity;
        ServiceName = name;
        AutoLog = false;
        CanStop = true;
    }

    static int Main(string[] args)
    {
        string folder = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
        if (args.Length != 1 || (args[0] != "Accounts" && args[0] != "Reports")
            || !Regex.IsMatch(folder, @"^[CD]:\\a\\_temp\\rc6ci-[0-9a-f]{12}$", RegexOptions.IgnoreCase)
            || Environment.UserInteractive || IntPtr.Size != 8 || Process.GetCurrentProcess().SessionId != 0)
            return 2;
        string name = Path.GetFileName(folder) + "-" + args[0];
        using (WindowsIdentity current = WindowsIdentity.GetCurrent())
        {
            var expected = (SecurityIdentifier)new NTAccount("NT SERVICE", name).Translate(typeof(SecurityIdentifier));
            if (!expected.Value.StartsWith("S-1-5-80-") || !expected.Equals(current.User)
                || new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))
                return 3;
        }
        using (var host = new TestService(folder, args[0], name))
            ServiceBase.Run(host);
        return 0;
    }

    Process Launch(string arguments)
    {
        var info = new ProcessStartInfo(Path.Combine(root, @"console\service\Scripts\python.exe"), "-IB " + arguments);
        info.UseShellExecute = false;
        info.CreateNoWindow = true;
        info.RedirectStandardOutput = info.RedirectStandardError = info.RedirectStandardInput = true;
        info.WorkingDirectory = Path.Combine(root, "console");
        info.EnvironmentVariables.Clear();
        info.EnvironmentVariables["SystemRoot"] = info.EnvironmentVariables["WINDIR"] =
            Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        info.EnvironmentVariables["TEMP"] = info.EnvironmentVariables["TMP"] = Path.Combine(root, role, "temp");
        info.EnvironmentVariables["PATH"] = Environment.SystemDirectory;
        var process = new Process { StartInfo = info };
        process.OutputDataReceived += delegate { };
        process.ErrorDataReceived += delegate { };
        if (!process.Start()) throw new InvalidOperationException();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    protected override void OnStart(string[] args)
    {
        Stage("host-job");
        // Session 0 only. Assign this host before spawning anything. Keep its sole,
        // non-inheritable job handle until process exit, including abnormal exits.
        var limits = new byte[144]; // JOBOBJECT_EXTENDED_LIMIT_INFORMATION on x64
        Buffer.BlockCopy(BitConverter.GetBytes(0x2000), 0, limits, 16, 4); // KILL_ON_JOB_CLOSE
        job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero || !SetInformationJobObject(job, 9, limits, (uint)limits.Length)
            || !AssignProcessToJobObject(job, Process.GetCurrentProcess().Handle))
            throw new Win32Exception();
        RequestAdditionalTime(60000);
        Stage("probe-launch");
        using (Process probe = Launch(Path.Combine(root, "fixture.py") + " " + role))
            if (!probe.WaitForExit(30000) || probe.ExitCode != 0)
                throw new InvalidOperationException("Service isolation or HTTPS check failed");
        string command = role == "Accounts"
            ? @"identity\setup_console.py serve --state " + Path.Combine(root, @"Accounts\site")
                + " --keys " + Path.Combine(root, @"Accounts\keys")
            : @"deploy\single_host\serve.py " + Path.Combine(root, @"Reports\candidate\profile.json");
        Stage("worker-launch");
        worker = Launch(command);
        Stage("worker-running");
        worker.Exited += delegate {
            try { Stage("worker-exit-" + worker.ExitCode.ToString()); }
            catch (IOException) { }
        };
        worker.EnableRaisingEvents = true;
    }

    protected override void OnStop()
    {
        // Once ServiceBase.Run returns this one-service process exits. The OS
        // ends only its private job, including any venv redirector descendants.
    }
}
