using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace NightSend.App;

/// <summary>Draws the pairing QR code: black modules on white with a quiet zone, so any phone camera can read it.</summary>
public sealed class QrView : Control
{
    bool[,] modules;

    public QrView() { Width = 264; Height = 264; }

    public void SetModules(bool[,] m) { modules = m; InvalidateVisual(); }

    public override void Render(DrawingContext ctx)
    {
        ctx.FillRectangle(Brushes.White, new Rect(0, 0, Bounds.Width, Bounds.Height));
        if (modules == null) return;
        int n = modules.GetLength(0);
        const double quiet = 4;
        double cell = Math.Min(Bounds.Width, Bounds.Height) / (n + 2 * quiet);
        for (int r = 0; r < n; r++)
            for (int c = 0; c < n; c++)
                if (modules[r, c])
                    ctx.FillRectangle(Brushes.Black, new Rect((c + quiet) * cell, (r + quiet) * cell, cell + 0.6, cell + 0.6));
    }
}
