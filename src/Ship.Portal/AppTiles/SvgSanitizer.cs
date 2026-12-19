using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Ship.Portal.AppTiles;

/// <summary>
/// Makes an SVG safe to serve from SHIP's own origin by rebuilding it from an allow-list: only drawing elements (shapes,
/// paths, groups, gradients, clip paths and masks, text), only presentation attributes, references only to the image's own
/// parts (<c>#id</c>). Scripts, event handlers, styles, links, embedded images and HTML, external references, entities and
/// DTDs never make it through; anything it can't read is refused. The result is served with a sandboxing CSP as well.
/// </summary>
internal static partial class SvgSanitizer
{
    public const string Namespace = "http://www.w3.org/2000/svg";
    private const string XLinkNamespace = "http://www.w3.org/1999/xlink";
    private const int MaxElements = 2000;
    private const int MaxDepth = 32;
    private const int MaxAttributeLength = 20_000;

    private static readonly HashSet<string> Elements = new(StringComparer.Ordinal)
    {
        "svg", "g", "defs", "title", "desc", "symbol", "use",
        "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
        "linearGradient", "radialGradient", "stop", "clipPath", "mask",
        "text", "tspan",
    };

    private static readonly HashSet<string> Attributes = new(StringComparer.Ordinal)
    {
        "id", "viewBox", "width", "height", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "d", "points",
        "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-miterlimit",
        "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "opacity", "transform", "offset", "stop-color", "stop-opacity",
        "gradientUnits", "gradientTransform", "spreadMethod", "clip-path", "clip-rule", "clipPathUnits", "mask", "maskUnits",
        "maskContentUnits", "preserveAspectRatio", "version", "font-size", "font-family", "font-weight", "font-style", "text-anchor",
        "dominant-baseline", "display", "visibility", "color", "dx", "dy",
    };

    // Only these may point at something, and only inside the image.
    private static readonly HashSet<string> Referencing = new(StringComparer.Ordinal) { "use", "linearGradient", "radialGradient" };

    /// <summary>The cleaned SVG as UTF-8, or null when it isn't an SVG image this can read.</summary>
    public static byte[]? Sanitize(byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        XElement root;
        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                MaxCharactersInDocument = content.Length * 2L + 1024,
            };
            using var stream = new MemoryStream(content, writable: false);
            using var reader = XmlReader.Create(stream, settings);
            root = XElement.Load(reader, LoadOptions.None);
        }
        catch (XmlException)
        {
            return null;
        }

        if (root.Name != XName.Get("svg", Namespace))
        {
            return null;
        }

        var count = 0;
        if (Copy(root, 0, ref count) is not { } clean)
        {
            return null;
        }

        var output = new StringBuilder();
        using (var writer = XmlWriter.Create(output, new XmlWriterSettings { OmitXmlDeclaration = true, Indent = false }))
        {
            clean.Save(writer);
        }

        return Encoding.UTF8.GetBytes(output.ToString());
    }

    private static XElement? Copy(XElement source, int depth, ref int count)
    {
        if (++count > MaxElements || depth > MaxDepth)
        {
            return null;
        }

        var copy = new XElement(XName.Get(source.Name.LocalName, Namespace));
        foreach (var attribute in source.Attributes())
        {
            if (attribute.IsNamespaceDeclaration)
            {
                continue;
            }

            if (CleanAttribute(source.Name.LocalName, attribute) is { } kept && copy.Attribute(kept.Name) is null)
            {
                // href and xlink:href both become href; the first one written wins.
                copy.Add(kept);
            }
        }

        foreach (var node in source.Nodes())
        {
            switch (node)
            {
                // Anything outside the allow-list goes with everything inside it (a script's text, a foreignObject's HTML).
                case XElement child when child.Name.NamespaceName == Namespace && Elements.Contains(child.Name.LocalName):
                    if (Copy(child, depth + 1, ref count) is not { } cleanChild)
                    {
                        return null;
                    }

                    copy.Add(cleanChild);
                    break;
                case XText text when source.Name.LocalName is "text" or "tspan" or "title" or "desc":
                    copy.Add(new XText(text.Value));
                    break;
            }
        }

        return copy;
    }

    private static XAttribute? CleanAttribute(string element, XAttribute attribute)
    {
        var value = attribute.Value;
        if (value.Length > MaxAttributeLength)
        {
            return null;
        }

        var name = attribute.Name;
        if ((name == XName.Get("href", XLinkNamespace) || name == XName.Get("href")) && Referencing.Contains(element))
        {
            return LocalReference().IsMatch(value) ? new XAttribute(XName.Get("href"), value) : null;
        }

        if (name.NamespaceName.Length != 0 || !Attributes.Contains(name.LocalName) || !SafeValue(value))
        {
            return null;
        }

        return new XAttribute(name.LocalName, value);
    }

    // Presentation values: numbers, names, colors, path data, transforms and url(#id) references to the image's own parts.
    private static bool SafeValue(string value)
    {
        if (!PlainValue().IsMatch(value))
        {
            return false;
        }

        var withoutReferences = OwnReference().Replace(value, string.Empty);
        return !withoutReferences.Contains("url", StringComparison.OrdinalIgnoreCase) &&
               !value.Contains("javascript", StringComparison.OrdinalIgnoreCase) &&
               !value.Contains("expression", StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex(@"\A[A-Za-z0-9#%(),.\s+\-_]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex PlainValue();

    [GeneratedRegex(@"url\(#[A-Za-z0-9_.\-]{1,100}\)", RegexOptions.CultureInvariant)]
    private static partial Regex OwnReference();

    [GeneratedRegex(@"\A#[A-Za-z0-9_.\-]{1,100}\z", RegexOptions.CultureInvariant)]
    private static partial Regex LocalReference();
}
