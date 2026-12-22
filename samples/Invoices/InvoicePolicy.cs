using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Invoices;

// These application handlers have no dependency on the test library.
public sealed class ActiveAccount : IAuthorizationRequirement;
public sealed class OwnsInvoice : IAuthorizationRequirement;

public sealed class AccountHandler : AuthorizationHandler<ActiveAccount>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, ActiveAccount requirement)
    {
        if (context.User.HasClaim("active", "yes")) context.Succeed(requirement);
        else context.Fail(new AuthorizationFailureReason(this, "Private account details"));
        return Task.CompletedTask;
    }
}

public sealed class OwnershipHandler : AuthorizationHandler<OwnsInvoice>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, OwnsInvoice requirement)
    {
        var id = (context.Resource as HttpContext)?.Request.RouteValues["id"]?.ToString();
        // Synthetic invoice 123 belongs to Alice. No client-supplied ownership flag.
        if (id == "123" && context.User.Identity?.Name == "Alice") context.Succeed(requirement);
        else context.Fail(new AuthorizationFailureReason(this, "Private ownership details"));
        return Task.CompletedTask;
    }
}

public static class InvoicePolicy
{
    public static void AddInvoicePolicy(this IServiceCollection services)
    {
        services.AddAuthorization(options => options.AddPolicy("edit", policy =>
            policy.RequireAuthenticatedUser().AddRequirements(new ActiveAccount(), new OwnsInvoice())));
        services.AddSingleton<IAuthorizationHandler, AccountHandler>();
        services.AddSingleton<IAuthorizationHandler, OwnershipHandler>();
    }
}
