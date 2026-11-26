#ifndef INNOVA_QT_SAFETEXT_H
#define INNOVA_QT_SAFETEXT_H

#include <QString>

namespace SafeText
{

/** A peer-supplied file name reduced to a plain base name: no directories, control or
 *  bidi characters, or leading dots. Empty input gives "download". */
QString FileName(const QString& name);

/** Removes control and bidi-override characters from text shown in a single line. */
QString OneLine(const QString& text);

} // namespace SafeText

#endif // INNOVA_QT_SAFETEXT_H
