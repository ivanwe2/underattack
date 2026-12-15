package modsec

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

// LogName is the file name of every daily log in the dataset's archive.
const LogName = "modsec_audit.anon.log"

// Day is one daily audit log inside the dataset's archive (owasp.zip), which
// has one folder per day, named like 01-Aug-2025.
type Day struct {
	Date    time.Time
	Name    string // the path inside the archive: "01-Aug-2025/modsec_audit.anon.log"
	archive string
}

// Days lists the daily logs in the archive at path, oldest first. The logs are
// read straight from the zip file, so the dataset needs no unpacking step.
func Days(path string) ([]Day, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var days []Day
	for _, f := range zr.File {
		dir, file, ok := strings.Cut(f.Name, "/")
		if !ok || file != LogName {
			continue // the folder entries themselves
		}
		date, err := time.Parse("02-Jan-2006", dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: the folder name is not a date: %w", path, f.Name, err)
		}
		days = append(days, Day{Date: date, Name: f.Name, archive: path})
	}
	if len(days) == 0 {
		return nil, fmt.Errorf("%s: no %s inside", path, LogName)
	}
	slices.SortFunc(days, func(a, b Day) int { return a.Date.Compare(b.Date) })
	return days, nil
}

// Open opens the day's log. Closing the result closes the archive too.
func (d Day) Open() (io.ReadCloser, error) {
	zr, err := zip.OpenReader(d.archive)
	if err != nil {
		return nil, err
	}
	f, err := zr.Open(d.Name)
	if err != nil {
		zr.Close()
		return nil, err
	}
	return archiveFile{f, zr}, nil
}

// archiveFile is a file inside a zip archive that closes the archive with it.
// Embedding fs.File gives it Read (and Stat); the Close below replaces the
// embedded one, like an override in C#.
type archiveFile struct {
	fs.File
	zr *zip.ReadCloser
}

func (a archiveFile) Close() error {
	return errors.Join(a.File.Close(), a.zr.Close())
}
