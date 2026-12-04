#include "csvmodelwriter.h"
#include "guisafety.h"

#include <QAbstractItemModel>
#include <QApplication>
#include <QFile>
#include <QProgressDialog>
#include <QTextStream>

CSVModelWriter::CSVModelWriter(const QString &filename, QObject *parent) :
    QObject(parent),
    filename(filename), fCanceled(false), model(0)
{
}

void CSVModelWriter::setModel(const QAbstractItemModel *model)
{
    this->model = model;
}

void CSVModelWriter::addColumn(const QString &title, int column, int role)
{
    Column col;
    col.title = title;
    col.column = column;
    col.role = role;

    columns.append(col);
}

static void writeValue(QTextStream &f, const QString &value)
{
    QString escaped = QString::fromStdString(CsvNeutralizeCell(value.toStdString()));
    escaped.replace('"', "\"\"");
    f << "\"" << escaped << "\"";
}

static void writeSep(QTextStream &f)
{
    f << ",";
}

static void writeNewline(QTextStream &f)
{
    f << "\n";
}

bool CSVModelWriter::write()
{
    QFile file(filename);
    if(!file.open(QIODevice::WriteOnly | QIODevice::Text))
        return false;
    QTextStream out(&file);

    int numRows = 0;
    if(model)
    {
        numRows = model->rowCount();
    }

    // Header row
    for(int i=0; i<columns.size(); ++i)
    {
        if(i!=0)
        {
            writeSep(out);
        }
        writeValue(out, columns[i].title);
    }
    writeNewline(out);

    // Large wallets take a while: show progress and keep the window responsive.
    QProgressDialog progress(tr("Exporting..."), tr("Cancel"), 0, numRows, QApplication::activeWindow());
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(500);

    // Data rows
    for(int j=0; j<numRows; ++j)
    {
        if (j % 500 == 0)
        {
            progress.setValue(j);
            if (progress.wasCanceled())
            {
                fCanceled = true;
                file.close();
                file.remove();
                return false;
            }
        }
        for(int i=0; i<columns.size(); ++i)
        {
            if(i!=0)
            {
                writeSep(out);
            }
            QVariant data = model->index(j, columns[i].column).data(columns[i].role);
            writeValue(out, data.toString());
        }
        writeNewline(out);
    }

    progress.setValue(numRows);
    file.close();

    return file.error() == QFile::NoError;
}

