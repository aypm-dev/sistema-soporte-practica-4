using Abstracciones.Seguridad;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Pruebas.Integracion;

public class ApiPruebaFactory : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("Base:MigrarAlIniciar", "false");
        builder.UseSetting("Seguridad:Exigir", "true");
        builder.UseSetting("Jwt:Clave", "clave-pruebas-integracion-de-al-menos-32-caracteres");
        builder.UseSetting("Jwt:Emisor", "SistemaSoporte");
        builder.UseSetting("Jwt:Audiencia", "SistemaSoporte.Clientes");
        builder.UseSetting("Jwt:Minutos", "60");
        builder.UseSetting("ConnectionStrings:SistemaSoporte", "Server=(localdb)\\Inexistente;Database=SinConexion");

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IUsuarioDA>();
            services.AddScoped<IUsuarioDA, UsuarioDAEnMemoria>();
        });
    }

    private sealed class UsuarioDAEnMemoria : IUsuarioDA
    {
        private static readonly Usuario Admin = new()
        {
            Id = 1,
            Nombre = "Administrador",
            Correo = "admin@soporte.local",
            ClaveHash = HasherPassword.Hashear("ClaveCorrecta123!"),
            Rol = RolUsuario.Admin,
            Activo = true
        };

        public Task<Usuario?> ObtenerPorCorreoAsync(string correo, CancellationToken ct = default) =>
            Task.FromResult(correo == Admin.Correo ? Admin : null);
    }
}
