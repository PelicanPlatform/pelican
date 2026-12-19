//go:build windows

package local_cache

import (
	"github.com/alecthomas/units"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/param"
)

func getCacheSize(cacheDir string, db *CacheDB, storageID StorageID) (cacheSize uint64, err error) {
	sizeStr := param.LocalCache_Size.GetString()
	if sizeStr == "" || sizeStr == "0" {
		return filesystemCacheSize(cacheDir, db, storageID)
	}
	signedCacheSize, err := units.ParseStrictBytes(sizeStr)
	if err != nil {
		return 0, err
	}
	return uint64(signedCacheSize), nil
}

// filesystemCacheSize sizes a cache directory to its filesystem, whatever
// LocalCache.Size says.  Pelican cannot determine a filesystem's size on
// Windows, so it uses 10GB.
func filesystemCacheSize(_ string, _ *CacheDB, _ StorageID) (uint64, error) {
	log.Warningln("Cache size is unset and Pelican is unable to determine filesystem size; using 10GB as the default")
	size, err := units.ParseStrictBytes("10GB")
	return uint64(size), err
}
