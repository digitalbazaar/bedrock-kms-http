/*!
 * Copyright (c) 2019-2026 Digital Bazaar, Inc.
 */
import * as bedrock from '@bedrock/core';
import * as brZCapStorage from '@bedrock/zcap-storage';
import {
  keystores,
  defaultModuleManager as moduleManager
} from '@bedrock/kms';
import {logger} from './logger.js';
import {meters} from '@bedrock/meter-usage-reporter';

// configure usage aggregator for webkms meters
export const SERVICE_TYPE = 'webkms';
meters.setAggregator({serviceType: SERVICE_TYPE, handler: _aggregateUsage});

export function reportOperationUsage({req, storage = 0}) {
  // do not wait for usage to be reported
  const {keystore, keystore: {meterId: id}} = req.webkms;
  meters.use({id, operations: 1, storage}).catch(
    error => logger.error(
      `Keystore (${keystore.id}) meter (${id}) usage error.`, {error}));
}

async function _aggregateUsage({meter, signal} = {}) {
  const {id: meterId} = meter;
  return keystores.getStorageUsage({
    meterId, moduleManager, aggregate: _addRevocationUsage, signal
  });
}

async function _addRevocationUsage({config, usage}) {
  // add storage units for revocations associated with the keystore
  const {id: keystoreId} = config;
  const storageCost = {
    ...bedrock.config.kms.storageCost,
    ...bedrock.config['kms-http'].storageCost
  };
  // if `count` is available, use it to count stored revocations
  if(brZCapStorage.revocations.count) {
    const {count} = await brZCapStorage.revocations.count(
      {rootTarget: keystoreId});
    usage.storage += count * storageCost.revocation;
  }
}
