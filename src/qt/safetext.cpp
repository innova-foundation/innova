#include "safetext.h"

namespace SafeText
{

static bool Unsafe(QChar c)
{
    const ushort u = c.unicode();
    if (u < 0x20 || u == 0x7f || (u >= 0x80 && u < 0xa0))
        return true;
    // bidi embeddings, overrides, isolates and marks
    if ((u >= 0x202a && u <= 0x202e) || (u >= 0x2066 && u <= 0x2069) ||
        u == 0x200e || u == 0x200f || u == 0x061c)
        return true;
    return false;
}

QString OneLine(const QString& text)
{
    QString out;
    out.reserve(text.size());
    for (const QChar c : text)
        if (!Unsafe(c))
            out.append(c);
    return out;
}

QString FileName(const QString& name)
{
    QString s = OneLine(name);
    const int slash = qMax(s.lastIndexOf('/'), s.lastIndexOf('\\'));
    if (slash >= 0)
        s = s.mid(slash + 1);
    s.remove(':');
    while (s.startsWith('.') || s.startsWith(' '))
        s.remove(0, 1);
    while (s.endsWith('.') || s.endsWith(' '))
        s.chop(1);
    if (s.size() > 200)
        s = s.right(200);
    return s.isEmpty() ? QString("download") : s;
}

} // namespace SafeText
