using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc;

namespace Pruebas.Integracion;

public class SeguridadIntegracionTests : IClassFixture<ApiPruebaFactory>
{
    private readonly HttpClient _cliente;

    public SeguridadIntegracionTests(ApiPruebaFactory factory)
    {
        _cliente = factory.CreateClient();
    }

    [Fact]
    public async Task Login_ConCredencialesIncorrectas_Devuelve401ConProblemDetails()
    {
        var respuesta = await _cliente.PostAsJsonAsync("/api/auth/login", new
        {
            correo = "admin@soporte.local",
            password = "clave-incorrecta"
        });

        Assert.Equal(HttpStatusCode.Unauthorized, respuesta.StatusCode);
        Assert.Equal("application/problem+json", respuesta.Content.Headers.ContentType?.MediaType);

        var detalle = await respuesta.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.NotNull(detalle);
        Assert.Equal(401, detalle.Status);
    }

    [Fact]
    public async Task RutaProtegida_SinToken_Devuelve401()
    {
        var respuesta = await _cliente.GetAsync("/api/tickets");

        Assert.Equal(HttpStatusCode.Unauthorized, respuesta.StatusCode);
    }
}
