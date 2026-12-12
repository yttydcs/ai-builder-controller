package storage

import (
	"path/filepath"
	"strings"
	"time"
)

func localStorageDriver() builtinStorageDriver {
	d := storageDescriptor("local_fs", "Local filesystem", "local", "Controller filesystem",
		StorageDriverField{Key: "rootPath", Label: "Root path", Type: "text", AdminOnly: true})
	d.AdminOnly, d.Capabilities.QuotaReport = true, true
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		p := setting(c, "rootPath", "")
		if p != "" && (!filepath.IsAbs(p) || !label(p, 4096)) {
			return invalid("Local rootPath must be an absolute directory.")
		}
		return nil
	}, open: func(s *Store, id string, c map[string]any) (StorageInstance, error) {
		return NewLocal(setting(c, "rootPath", filepath.Join(s.Directory, "local-"+id))), nil
	}}
}

func s3StorageDriver() builtinStorageDriver {
	d := storageDescriptor("s3", "S3 compatible", "object", "AWS S3, MinIO and S3-compatible object storage",
		StorageDriverField{Key: "endpoint", Label: "Endpoint", Type: "text", Required: true},
		StorageDriverField{Key: "region", Label: "Region", Type: "text", DefaultValue: "us-east-1"},
		StorageDriverField{Key: "bucket", Label: "Bucket", Type: "text", Required: true},
		StorageDriverField{Key: "accessKeyId", Label: "Access key ID", Type: "text", Required: true},
		StorageDriverField{Key: "secretAccessKey", Label: "Secret access key", Type: "password", Required: true, Secret: true},
		StorageDriverField{Key: "rootPrefix", Label: "Object prefix", Type: "text"},
		StorageDriverField{Key: "forcePathStyle", Label: "Path-style addressing", Type: "boolean", DefaultValue: true},
		StorageDriverField{Key: "transferMode", Label: "Download mode", Type: "select", DefaultValue: "proxy", Options: []storageFieldOption{{"proxy", "Proxy through Controller"}, {"redirect", "Presigned redirect"}}})
	d.Capabilities.DirectRedirect = true
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		if _, err := Endpoint(setting(c, "endpoint", "")); err != nil {
			return err
		}
		if !safeID(setting(c, "bucket", "")) || !safeID(setting(c, "region", "us-east-1")) || !label(setting(c, "accessKeyId", ""), 512) || strings.ContainsAny(setting(c, "accessKeyId", ""), "/, ") {
			return invalid("S3 requires a valid bucket, region and access key ID.")
		}
		_, err := Path(setting(c, "rootPrefix", ""))
		return err
	}, open: func(s *Store, id string, c map[string]any) (StorageInstance, error) {
		return NewS3(c, s.deviceHTTPClientLocked(id), s.now)
	}}
}

func webdavStorageDriver() builtinStorageDriver {
	d := storageDescriptor("webdav", "WebDAV", "protocol", "WebDAV-compatible remote filesystem",
		StorageDriverField{Key: "endpointUrl", Label: "Endpoint URL", Type: "text", Required: true},
		StorageDriverField{Key: "username", Label: "Username", Type: "text"},
		StorageDriverField{Key: "password", Label: "Password", Type: "password", Secret: true},
		StorageDriverField{Key: "rootPath", Label: "Root path", Type: "text", DefaultValue: "/"})
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		if _, err := Endpoint(setting(c, "endpointUrl", "")); err != nil {
			return err
		}
		_, err := Path(setting(c, "rootPath", "/"))
		return err
	}, open: func(s *Store, id string, c map[string]any) (StorageInstance, error) {
		return NewWebDAV(c, s.deviceHTTPClientLocked(id))
	}}
}

func googleStorageDriver() builtinStorageDriver {
	d := storageDescriptor("google_drive", "Google Drive", "cloud_drive", "Google Drive with account storage quota",
		StorageDriverField{Key: "clientId", Label: "OAuth client ID", Type: "text"},
		StorageDriverField{Key: "clientSecret", Label: "OAuth client secret", Type: "password", Secret: true},
		StorageDriverField{Key: "refreshToken", Label: "OAuth refresh token", Type: "password", Secret: true},
		StorageDriverField{Key: "rcloneTokenJson", Label: "rclone token JSON", Type: "password", Secret: true},
		StorageDriverField{Key: "accessToken", Label: "OAuth access token", Type: "password", Secret: true},
		StorageDriverField{Key: "tokenExpiry", Label: "OAuth token expiry", Type: "password", Secret: true},
		StorageDriverField{Key: "rootFolderPath", Label: "Drive root", Type: "text", DefaultValue: "/AIBuilder-Storage"},
		StorageDriverField{Key: "qpsLimit", Label: "Requests per second", Type: "number", DefaultValue: 2})
	d.Capabilities.QuotaReport = true
	d.Capabilities.OAuthProvider = "google_drive"
	return builtinStorageDriver{descriptor: d, validate: ValidateGoogleConfig, open: func(s *Store, id string, c map[string]any) (StorageInstance, error) {
		return NewGoogleDrive(s.Ctx, s.now, GoogleEndpoints{
			Token: s.GoogleTokenURL, API: s.GoogleAPIURL, Upload: s.GoogleUploadURL,
		}, s.deviceHTTPClientLocked(id), c, func(d *GoogleDrive, token GoogleToken) error {
			return s.persistGoogleToken(id, d, token)
		})
	}}
}

func (s *Store) persistGoogleToken(id string, drive *GoogleDrive, token GoogleToken) error {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if s.Instances[id] != drive {
		return nil
	}
	dev, ok := s.Registry.Devices[id]
	if !ok {
		return missing()
	}
	config, err := s.DeviceConfig(id, dev)
	if err != nil {
		return err
	}
	config["accessToken"], config["refreshToken"], config["tokenExpiry"] = token.AccessToken, token.RefreshToken, token.Expiry.Format(time.RFC3339Nano)
	dev, err = s.ProtectDevice(dev.StorageDevice, config)
	if err != nil {
		return err
	}
	next := s.Registry.Clone()
	next.Devices[id] = dev
	return s.SaveRegistry(next)
}
