using Microsoft.AspNetCore.Builder;
var app = WebApplication.Create(args);
app.MapGet("/ping", () => "pong");
app.MapPost("/charge", () => "ok").RequireAuthorization();
app.Run();
