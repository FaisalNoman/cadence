// NuGet: Microsoft.IdentityModel.JsonWebTokens
//        Microsoft.IdentityModel.Protocols.OpenIdConnect
using System;
using System.Collections.Concurrent;
using System.Configuration;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.ServiceModel.Configuration;
using System.ServiceModel.Description;
using System.ServiceModel.Dispatcher;
using System.Threading;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AzureOAuthValidator
{
    public class JwtRoleBehavior : IEndpointBehavior, IDispatchMessageInspector
    {
        // One metadata/JWKS cache per authority. Handles caching, refresh and key rollover.
        private static readonly ConcurrentDictionary<string, ConfigurationManager<OpenIdConnectConfiguration>> Managers =
            new ConcurrentDictionary<string, ConfigurationManager<OpenIdConnectConfiguration>>(StringComparer.OrdinalIgnoreCase);

        private static readonly JsonWebTokenHandler Handler = new JsonWebTokenHandler { MapInboundClaims = false };

        private readonly ConfigurationManager<OpenIdConnectConfiguration> oidc;
        private readonly string audience;
        private readonly string[] roles;

        public JwtRoleBehavior(string authority, string audience, string roles)
        {
            if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new ArgumentException("Authority must be an absolute HTTPS URL.", nameof(authority));
            if (string.IsNullOrWhiteSpace(audience))
                throw new ArgumentException("Audience must be configured.", nameof(audience));

            var metadata = authority.TrimEnd('/') + "/.well-known/openid-configuration";
            oidc = Managers.GetOrAdd(metadata, m => new ConfigurationManager<OpenIdConnectConfiguration>(
                m, new OpenIdConnectConfigurationRetriever(), new HttpDocumentRetriever { RequireHttps = true }));

            this.audience = audience;
            this.roles = (roles ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                                      .Select(r => r.Trim()).ToArray();
        }

        public object AfterReceiveRequest(ref Message request, IClientChannel channel, InstanceContext instanceContext)
        {
            var token = GetBearerToken(request)
                ?? throw new FaultException("A bearer access token is required.");

            var result = Validate(token);
            if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                oidc.RequestRefresh();          // signing keys rolled over
                result = Validate(token);
            }
            if (!result.IsValid)
                throw new FaultException("The bearer access token is invalid or could not be validated.");

            var principal = new ClaimsPrincipal(result.ClaimsIdentity);
            if (roles.Length > 0 && !roles.Any(principal.IsInRole))
                throw new FaultException("Access denied: required role missing.");

            var previous = Thread.CurrentPrincipal;
            Thread.CurrentPrincipal = principal;
            return previous;
        }

        public void BeforeSendReply(ref Message reply, object correlationState) =>
            Thread.CurrentPrincipal = correlationState as System.Security.Principal.IPrincipal;

        private TokenValidationResult Validate(string token)
        {
            var config = oidc.GetConfigurationAsync(CancellationToken.None).GetAwaiter().GetResult();
            var parameters = new TokenValidationParameters
            {
                ValidIssuer = config.Issuer,
                ValidAudience = audience,
                IssuerSigningKeys = config.SigningKeys,
                ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                RequireExpirationTime = true,
                RequireSignedTokens = true,
                RoleClaimType = "roles",        // Entra ID app roles
                NameClaimType = "name"
            };
            // Does NOT throw on bad tokens - it returns IsValid = false.
            return Handler.ValidateTokenAsync(token, parameters).GetAwaiter().GetResult();
        }

        private static string GetBearerToken(Message request)
        {
            if (!request.Properties.TryGetValue(HttpRequestMessageProperty.Name, out var prop)) return null;
            var header = (prop as HttpRequestMessageProperty)?.Headers[HttpRequestHeader.Authorization];
            const string scheme = "Bearer ";
            return header != null && header.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)
                ? header.Substring(scheme.Length).Trim()
                : null;
        }

        public void ApplyDispatchBehavior(ServiceEndpoint endpoint, EndpointDispatcher dispatcher) =>
            dispatcher.DispatchRuntime.MessageInspectors.Add(this);
        public void AddBindingParameters(ServiceEndpoint endpoint, BindingParameterCollection parameters) { }
        public void ApplyClientBehavior(ServiceEndpoint endpoint, ClientRuntime clientRuntime) { }
        public void Validate(ServiceEndpoint endpoint) { }
    }

    // App.config: <jwtRole authority="https://login.microsoftonline.com/{tenant}/v2.0"
    //                     audience="api://your-app-id" roles="Admin,Reader" />
    public class JwtRoleBehaviorElement : BehaviorExtensionElement
    {
        [ConfigurationProperty("authority", IsRequired = true)]
        public string Authority => (string)this["authority"];

        [ConfigurationProperty("audience", IsRequired = true)]
        public string Audience => (string)this["audience"];

        [ConfigurationProperty("roles")]
        public string Roles => (string)this["roles"];

        public override Type BehaviorType => typeof(JwtRoleBehavior);
        protected override object CreateBehavior() => new JwtRoleBehavior(Authority, Audience, Roles);
    }
}
