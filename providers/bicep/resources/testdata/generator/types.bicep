metadata description = 'Storage account with a naming function'

@export()
type skuName = 'Standard_LRS' | 'Standard_GRS'

type storageConfig = {
  name: string
  sku: skuName
}

func buildName(prefix string) string => '${prefix}${uniqueString(resourceGroup().id)}'

param config storageConfig
param location string = resourceGroup().location

resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: buildName(config.name)
  location: location
  sku: {
    name: config.sku
  }
  kind: 'StorageV2'
}

output id string = sa.id
