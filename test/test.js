/*!
 * Copyright (c) 2019-2022 Digital Bazaar, Inc. All rights reserved.
 */
import * as bedrock from '@bedrock/core';
import {handlers} from '@bedrock/meter-http';
import '@bedrock/https-agent';
import '@bedrock/kms';
import '@bedrock/kms-http';
import '@bedrock/meter';
import '@bedrock/meter-usage-reporter';
import '@bedrock/security-context';
import '@bedrock/ssm-mongodb';
import '@bedrock/test';
import '@bedrock/karma';

const kmsModulesByProduct = new Map([
  ['restricted-kms', ['ssm-v1']],
  ['empty-kms-module-list', []],
  ['invalid-kms-module-list', 'ssm-v1']
]);

bedrock.events.on('bedrock.init', async () => {
  // Register meter handlers before `bedrock.start`.
  handlers.setCreateHandler({
    handler({meter} = {}) {
      // use configured meter usage reporter as service ID for tests
      meter.serviceId = bedrock.config['app-identity'].seeds.services.webkms.id;
      return {meter};
    }
  });
  handlers.setFetchHandler({
    handler({meter} = {}) {
      const kmsModules = kmsModulesByProduct.get(meter.product.id);
      if(kmsModules) {
        meter.limits = {
          operations: -1,
          storage: -1,
          attenuations: {webkms: {kmsModules}}
        };
      }
      return {meter};
    }
  });
  handlers.setUpdateHandler({handler: ({meter} = {}) => ({meter})});
  handlers.setRemoveHandler({handler: ({meter} = {}) => ({meter})});
  handlers.setUseHandler({handler: ({meter} = {}) => ({meter})});
});

bedrock.start();
