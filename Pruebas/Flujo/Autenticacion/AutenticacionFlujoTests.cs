using Abstracciones.Seguridad;
using Flujo.Seguridad;
using Moq;

namespace Pruebas;

public class AutenticacionFlujoTests
{
    private const string ClaveValida = "Soporte2026!";

    private readonly Mock<IUsuarioDA> _usuarios = new();
    private readonly Mock<IGeneradorToken> _generador = new();
    private readonly AutenticacionFlujo _flujo;

    public AutenticacionFlujoTests()
    {
        _flujo = new AutenticacionFlujo(_usuarios.Object, _generador.Object);
    }

    private static Usuario UsuarioPrueba(bool activo = true) => new()
    {
        Id = 1,
        Nombre = "Admin",
        Correo = "admin@soporte.local",
        ClaveHash = HasherPassword.Hashear(ClaveValida),
        Rol = RolUsuario.Admin,
        Activo = activo
    };

    [Fact]
    public async Task IniciarSesion_ConCredencialesValidas_DevuelveSesionYGeneraTokenUnaVez()
    {
        var usuario = UsuarioPrueba();
        var expira = new DateTime(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        _usuarios.Setup(u => u.ObtenerPorCorreoAsync("admin@soporte.local", It.IsAny<CancellationToken>()))
                 .ReturnsAsync(usuario);
        _generador.Setup(g => g.Generar(usuario))
                  .Returns(("token-jwt-prueba", expira));

        var sesion = await _flujo.IniciarSesionAsync(new LoginDto
        {
            Correo = "admin@soporte.local",
            Password = ClaveValida
        }, CancellationToken.None);

        Assert.Equal("token-jwt-prueba", sesion.Token);
        Assert.Equal("Admin", sesion.Rol);
        _generador.Verify(g => g.Generar(usuario), Times.Once);
    }

    [Fact]
    public async Task IniciarSesion_ConCorreoInexistente_LanzaCredencialesInvalidasYNoGeneraToken()
    {
        _usuarios.Setup(u => u.ObtenerPorCorreoAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                 .ReturnsAsync((Usuario?)null);

        await Assert.ThrowsAsync<CredencialesInvalidasException>(() =>
            _flujo.IniciarSesionAsync(new LoginDto
            {
                Correo = "noexiste@soporte.local",
                Password = ClaveValida
            }, CancellationToken.None));

        _generador.Verify(g => g.Generar(It.IsAny<Usuario>()), Times.Never);
    }

    [Fact]
    public async Task IniciarSesion_ConContrasenaIncorrecta_LanzaCredencialesInvalidas()
    {
        _usuarios.Setup(u => u.ObtenerPorCorreoAsync("admin@soporte.local", It.IsAny<CancellationToken>()))
                 .ReturnsAsync(UsuarioPrueba());

        await Assert.ThrowsAsync<CredencialesInvalidasException>(() =>
            _flujo.IniciarSesionAsync(new LoginDto
            {
                Correo = "admin@soporte.local",
                Password = "ClaveIncorrecta!"
            }, CancellationToken.None));
    }

    [Fact]
    public async Task IniciarSesion_ConUsuarioInactivo_LanzaCredencialesInvalidas()
    {
        _usuarios.Setup(u => u.ObtenerPorCorreoAsync("admin@soporte.local", It.IsAny<CancellationToken>()))
                 .ReturnsAsync(UsuarioPrueba(activo: false));

        await Assert.ThrowsAsync<CredencialesInvalidasException>(() =>
            _flujo.IniciarSesionAsync(new LoginDto
            {
                Correo = "admin@soporte.local",
                Password = ClaveValida
            }, CancellationToken.None));
    }

    [Fact]
    public async Task IniciarSesion_NormalizaCorreoAntesDeConsultarDA()
    {
        var usuario = UsuarioPrueba();
        _usuarios.Setup(u => u.ObtenerPorCorreoAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                 .ReturnsAsync(usuario);
        _generador.Setup(g => g.Generar(usuario))
                  .Returns(("token-jwt-prueba", DateTime.UtcNow.AddHours(1)));

        await _flujo.IniciarSesionAsync(new LoginDto
        {
            Correo = "  ADMIN@Soporte.LOCAL  ",
            Password = ClaveValida
        }, CancellationToken.None);

        _usuarios.Verify(u => u.ObtenerPorCorreoAsync("admin@soporte.local", It.IsAny<CancellationToken>()), Times.Once);
    }
}
