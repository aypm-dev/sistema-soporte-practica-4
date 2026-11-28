using Flujo.Tickets;

namespace Pruebas;

public class TicketCsvTests
{
    [Theory]
    [InlineData("Hola, mundo", "\"Hola, mundo\"")]
    [InlineData("Dijo \"hola\"", "\"Dijo \"\"hola\"\"\"")]
    [InlineData("=SUMA(A1:A2)", "'=SUMA(A1:A2)")] // probar injección de fórmula
    public void Escapar_AplicaLasReglasDeCsv(string entrada, string esperado)
    {
        Assert.Equal(esperado, TicketCsv.Escapar(entrada));
    }
}
