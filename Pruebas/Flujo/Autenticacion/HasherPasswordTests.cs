using Abstracciones.Seguridad;

namespace Pruebas;

public class HasherPasswordTests
{
    [Fact]
    public void Hashear_NoDevuelveContrasenaEnTextoPlano()
    {
        var password = "MiPassword123!";

        var hash = HasherPassword.Hashear(password);

        Assert.NotEqual(password, hash);
        Assert.DoesNotContain(password, hash);
    }

    [Fact]
    public void Hashear_MismaContrasenaDosVeces_GeneraHashesDistintos()
    {
        // Probar si el Salt cambia el hash en cada llamada
        var primero = HasherPassword.Hashear("MiPassword123!");
        var segundo = HasherPassword.Hashear("MiPassword123!");

        Assert.NotEqual(primero, segundo);
    }

    [Fact]
    public void Verificar_ConContrasenaCorrecta_DevuelveTrue()
    {
        var hash = HasherPassword.Hashear("MiPassword123!");

        Assert.True(HasherPassword.Verificar("MiPassword123!", hash));
    }

    [Fact]
    public void Verificar_ConContrasenaIncorrecta_DevuelveFalse()
    {
        var hash = HasherPassword.Hashear("MiPassword123!");

        Assert.False(HasherPassword.Verificar("test", hash));
    }

    [Fact]
    public void Verificar_ConHashCorrupto_DevuelveFalse()
    {
        Assert.False(HasherPassword.Verificar("MiPassword123!", "hash_falso"));
    }
}
