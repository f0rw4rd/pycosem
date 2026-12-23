// Mono has no System.Deployment.Application. GXDLMSDirector only uses it for
// its self-updater, which the headless runner never reaches.
namespace System.Deployment.Application
{
    public class DeploymentException : System.Exception { }
    public class DeploymentDownloadException : DeploymentException { }
    public class InvalidDeploymentException : DeploymentException { }
    public class UpdateCheckInfo { public bool UpdateAvailable { get { return false; } } }
    public class ApplicationDeployment
    {
        public static bool IsNetworkDeployed { get { return false; } }
        public static ApplicationDeployment CurrentDeployment { get { return null; } }
        public bool IsFirstRun { get { return false; } }
        public UpdateCheckInfo CheckForDetailedUpdate() { return new UpdateCheckInfo(); }
        public bool Update() { return false; }
    }
}
