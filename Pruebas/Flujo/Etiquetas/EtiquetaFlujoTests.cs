using Abstracciones.Etiquetas;
using Abstracciones.Excepciones;
using Flujo.Etiquetas;
using Moq;

namespace Pruebas;

public class EtiquetaFlujoTests
{
    private readonly Mock<IEtiquetaDA> _da = new();
    private readonly EtiquetaFlujo _flujo;

    public EtiquetaFlujoTests()
    {
        _flujo = new EtiquetaFlujo(_da.Object);
    }

    [Fact]
    public async Task Crear_RecortaNombreYDejaColorEnMinuscula()
    {
        _da.Setup(d => d.ObtenerPorNombreAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
           .ReturnsAsync((Etiqueta?)null);
        _da.Setup(d => d.AgregarAsync(It.IsAny<Etiqueta>(), It.IsAny<CancellationToken>()))
           .ReturnsAsync((Etiqueta e, CancellationToken _) => e);

        var resultado = await _flujo.CrearAsync(new EtiquetaCrearDto
        {
            Nombre = "  Urgente  ",
            Color = "#FF8800"
        }, CancellationToken.None);

        Assert.Equal("Urgente", resultado.Nombre);
        Assert.Equal("#ff8800", resultado.Color);
    }

    [Fact]
    public async Task Crear_ConNombreRepetido_LanzaConflictoYNoLlamaAgregar()
    {
        _da.Setup(d => d.ObtenerPorNombreAsync("Urgente", It.IsAny<CancellationToken>()))
           .ReturnsAsync(new Etiqueta { Id = 1, Nombre = "Urgente", Color = "#ff0000" });

        await Assert.ThrowsAsync<ConflictoException>(() =>
            _flujo.CrearAsync(new EtiquetaCrearDto
            {
                Nombre = "  Urgente  ",
                Color = "#ff0000"
            }, CancellationToken.None));

        _da.Verify(d => d.AgregarAsync(It.IsAny<Etiqueta>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Obtener_ConIdInexistente_LanzaNoEncontrado()
    {
        _da.Setup(d => d.ObtenerPorIdAsync(99, It.IsAny<CancellationToken>()))
           .ReturnsAsync((Etiqueta?)null);

        await Assert.ThrowsAsync<NoEncontradoException>(() =>
            _flujo.ObtenerAsync(99, CancellationToken.None));
    }
}
