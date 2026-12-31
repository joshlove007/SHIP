using Ship.Broker.Core.History;
using Ship.Ldap.History;

namespace Ship.Broker.Linux;

/// <summary><c>ship-broker activity verify</c>: checks the activity log's hash chain, and prints the newest hash to compare with the one logged.</summary>
internal static class ActivityCommand
{
    public static int Verify(BrokerFolder folder, TextWriter output, TextWriter error)
    {
        AuditLogCheck check;
        try
        {
            check = new FileAuditLog(LinuxBrokerServices.ActivityFolder(folder)).Verify();
        }
        catch (AuditLogException ex)
        {
            error.WriteLine(ex.Message);
            return 1;
        }

        if (check.Last is { } last)
        {
            output.WriteLine($"Records {check.First} to {last}. Newest hash: {check.Head}");
        }
        else
        {
            output.WriteLine("The activity log is empty.");
        }

        if (check.CutShort is { } cut)
        {
            output.WriteLine(cut);
        }

        if (check.Problem is { } problem)
        {
            error.WriteLine(problem);
            return 1;
        }

        return 0;
    }
}
