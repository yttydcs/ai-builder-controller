package storage

type StorageDriverField struct {
	Key          string               `json:"key"`
	Label        string               `json:"label"`
	Type         string               `json:"type"`
	Required     bool                 `json:"required,omitempty"`
	DefaultValue any                  `json:"defaultValue,omitempty"`
	Placeholder  string               `json:"placeholder,omitempty"`
	HelpText     string               `json:"helpText,omitempty"`
	Secret       bool                 `json:"secret,omitempty"`
	AdminOnly    bool                 `json:"adminOnly,omitempty"`
	Options      []storageFieldOption `json:"options,omitempty"`
}

type storageFieldOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type StorageDriverCapabilities struct {
	NativeDir      bool   `json:"nativeDir"`
	RangeRead      bool   `json:"rangeRead"`
	StreamingWrite bool   `json:"streamingWrite"`
	DirectRedirect bool   `json:"directRedirect"`
	QuotaReport    bool   `json:"quotaReport"`
	OAuthProvider  string `json:"oauthProvider,omitempty"`
}

type StorageDriverDescriptor struct {
	ID           string                    `json:"id"`
	Name         string                    `json:"name"`
	Category     string                    `json:"category"`
	Description  string                    `json:"description"`
	AdminOnly    bool                      `json:"adminOnly,omitempty"`
	Capabilities StorageDriverCapabilities `json:"capabilities"`
	Fields       []StorageDriverField      `json:"fields"`
	SetupGuide   []string                  `json:"setupGuide,omitempty"`
}

type StorageDriver interface {
	Descriptor() StorageDriverDescriptor
	ValidateConfig(map[string]any) error
	OpenInstance(*Store, string, map[string]any) (StorageInstance, error)
}

type StorageInstance = Instance

type builtinStorageDriver struct {
	descriptor StorageDriverDescriptor
	validate   func(map[string]any) error
	open       func(*Store, string, map[string]any) (StorageInstance, error)
}

func (d builtinStorageDriver) Descriptor() StorageDriverDescriptor { return d.descriptor }

func (d builtinStorageDriver) ValidateConfig(config map[string]any) error {
	fields := make(map[string]StorageDriverField, len(d.descriptor.Fields))
	for _, field := range d.descriptor.Fields {
		fields[field.Key] = field
		if field.Required && (config[field.Key] == nil || config[field.Key] == "") {
			return invalid("Storage driver requires " + field.Key + ".")
		}
	}
	for key, value := range config {
		field, ok := fields[key]
		if !ok {
			return invalid("Unknown storage driver field.")
		}
		switch field.Type {
		case "boolean":
			if _, ok := value.(bool); ok {
				continue
			}
		case "number":
			if _, ok := value.(float64); ok {
				continue
			}
		default:
			if text, ok := value.(string); ok && bounded(text, 64<<10) {
				if field.Type != "select" {
					continue
				}
				for _, option := range field.Options {
					if text == option.Value {
						goto nextField
					}
				}
			}
		}
		return invalid("Invalid storage driver field " + key + ".")
	nextField:
	}
	if d.validate != nil {
		return d.validate(config)
	}
	return nil
}

func (d builtinStorageDriver) OpenInstance(s *Store, id string, config map[string]any) (StorageInstance, error) {
	return d.open(s, id, config)
}

func storageDrivers() map[string]StorageDriver {
	drivers := map[string]StorageDriver{}
	for _, driver := range []builtinStorageDriver{localStorageDriver(), nodeStorageDriver(), s3StorageDriver(), googleStorageDriver(), webdavStorageDriver()} {
		drivers[driver.descriptor.ID] = driver
	}
	return drivers
}

func storageDescriptor(id, name, category, description string, fields ...StorageDriverField) StorageDriverDescriptor {
	return StorageDriverDescriptor{ID: id, Name: name, Category: category, Description: description,
		Fields: fields, Capabilities: StorageDriverCapabilities{NativeDir: true, RangeRead: true, StreamingWrite: true}}
}
