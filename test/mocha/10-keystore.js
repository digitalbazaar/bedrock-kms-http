/*!
 * Copyright (c) 2019-2026 Digital Bazaar, Inc.
 */
import * as bedrock from '@bedrock/core';
import * as helpers from './helpers.js';
import {DEFAULT_HEADERS, httpClient} from '@digitalbazaar/http-client';
import {agent} from '@bedrock/https-agent';
import {CapabilityAgent} from '@digitalbazaar/webkms-client';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {meters} from '@bedrock/meter-usage-reporter';
import {mockData} from './mock.data.js';
import {
  signCapabilityInvocation
} from '@digitalbazaar/http-signature-zcap-invoke';
import {ZcapClient} from '@digitalbazaar/ezcap';

describe('bedrock-kms-http API', () => {
  describe('keystores', () => {
    it('creates a keystore', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent});
      } catch(e) {
        err = e;
      }
      assertNoError(err);
      should.exist(result);
      result.should.have.keys([
        'controller', 'id', 'sequence', 'kmsModule', 'meterId'
      ]);
      result.sequence.should.equal(0);
      const {id: capabilityAgentId} = capabilityAgent;
      result.controller.should.equal(capabilityAgentId);
    });
    it('creates a keystore with an allowed KMS module', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});
      const {id: meterId} = await helpers.createMeter({
        capabilityAgent, productId: 'restricted-kms'
      });

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, meterId});
      } catch(e) {
        err = e;
      }
      assertNoError(err);
      should.exist(result);
      result.kmsModule.should.equal('ssm-v1');
    });
    it('aggregates storage for a keystore without revocations', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5a676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});
      const {meterId} = await helpers.createKeystore({capabilityAgent});

      await meters.reportEligibleSample();
      const {meter} = await meters.get({id: meterId});
      meter.usage.storage.should.equal(bedrock.config.kms.storageCost.keystore);
    });
    it('rejects a KMS module outside the allowlist', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});
      const {id: meterId} = await helpers.createMeter({
        capabilityAgent, productId: 'restricted-kms'
      });

      let err;
      let result;
      try {
        result = await helpers.createKeystore({
          capabilityAgent, meterId, kmsModule: 'ssm'
        });
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.status.should.equal(403);
      err.data.type.should.equal('NotAllowedError');
    });
    it('rejects a KMS module when the allowlist is empty', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});
      const {id: meterId} = await helpers.createMeter({
        capabilityAgent, productId: 'empty-kms-module-list'
      });

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, meterId});
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.status.should.equal(403);
      err.data.type.should.equal('NotAllowedError');
    });
    it('rejects a KMS module when the allowlist is a string', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});
      const {id: meterId} = await helpers.createMeter({
        capabilityAgent, productId: 'invalid-kms-module-list'
      });

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, meterId});
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.status.should.equal(403);
      err.data.type.should.equal('NotAllowedError');
    });
    it('creates a keystore including proper ipAllowList', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});

      const ipAllowList = ['127.0.0.1/32', '::1/128'];

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, ipAllowList});
      } catch(e) {
        err = e;
      }
      assertNoError(err);
      should.exist(result);
      result.should.have.keys([
        'controller', 'id', 'ipAllowList', 'sequence', 'kmsModule', 'meterId'
      ]);
      result.sequence.should.equal(0);
      const {id: capabilityAgentId} = capabilityAgent;
      result.controller.should.equal(capabilityAgentId);
      result.ipAllowList.should.eql(ipAllowList);
    });
    it('returns error on invalid ipAllowList', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});

      // this is not a valid CIDR
      const ipAllowList = ['127.0.0.1/33'];

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, ipAllowList});
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.data.details.errors.should.have.length(1);
      const [error] = err.data.details.errors;
      error.name.should.equal('ValidationError');
      error.message.should.contain('match pattern');
      error.details.path.should.equal('.ipAllowList[0]');
    });
    it('returns error on invalid ipAllowList', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});

      // an empty allow list is invalid
      const ipAllowList = [];

      let err;
      let result;
      try {
        result = await helpers.createKeystore({capabilityAgent, ipAllowList});
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.data.details.errors.should.have.length(1);
      const [error] = err.data.details.errors;
      error.name.should.equal('ValidationError');
      error.message.should.contain('NOT have fewer than 1 items');
      error.details.path.should.equal('.ipAllowList');
    });
    it('throws error on no sequence in postKeystoreBody validation',
      async () => {
        const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
        const handle = 'testKey1';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const kmsBaseUrl = `${bedrock.config.server.baseUri}/kms`;
        const url = `${kmsBaseUrl}/keystores`;
        const config = {
          controller: capabilityAgent.id
        };

        let err;
        let result;
        try {
          result = await httpClient.post(url, {agent, json: config});
        } catch(e) {
          err = e;
        }
        should.exist(err);
        should.not.exist(result);
        err.data.type.should.equal('ValidationError');
        err.data.message.should.equal(
          'A validation error occurred in ' +
          'the \'postKeystoreBody\' validator.');
      });
    it('throws error with no controller in zcap validation', async () => {
      const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
      const handle = 'testKey1';
      const capabilityAgent = await CapabilityAgent.fromSecret(
        {secret, handle});

      const keystore = await helpers.createKeystore({capabilityAgent});

      const zcap = mockData.zcaps.zero;
      delete zcap.controller;

      const url =
        `${keystore.id}/zcaps/revocations/${encodeURIComponent(zcap.id)}`;

      let err;
      let result;
      try {
        result = await httpClient.post(url, {agent, json: zcap});
      } catch(e) {
        err = e;
      }
      should.exist(err);
      should.not.exist(result);
      err.data.type.should.equal('ValidationError');
      err.data.message.should.equal(
        'A validation error occurred in the \'delegatedZcap\' validator.');
    });

    describe(`get a controller's keystore configs`, () => {
      it('gets two keystores', async () => {
        const secret = 'e3ecebb0-d94f-47bf-b11b-5ac08ce37f5d';
        const handle = 'testKey1';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const keystore1 = await helpers.createKeystore({capabilityAgent});
        const keystore2 = await helpers.createKeystore({capabilityAgent});

        let err;
        let result;
        try {
          const kmsBaseUrl = `${bedrock.config.server.baseUri}/kms`;
          const url = `${kmsBaseUrl}/keystores`;
          result = await helpers.getKeystores({url, capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.keys(['results']);
        result.results.length.should.equal(2);
        result.results[0].id.should.equal(keystore1.id);
        result.results[0].controller.should.equal(capabilityAgent.id);
        result.results[1].id.should.equal(keystore2.id);
        result.results[1].controller.should.equal(capabilityAgent.id);
      });
    }); // get keystore configs

    describe('get keystore config', () => {
      it('gets a keystore', async () => {
        const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
        const handle = 'testKey1';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const keystore = await helpers.createKeystore({capabilityAgent});
        let err;
        let result;
        try {
          result = await helpers.getKeystore(
            {id: keystore.id, capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.keys([
          'controller', 'id', 'sequence', 'kmsModule', 'meterId'
        ]);
        result.id.should.equal(keystore.id);
      });
      it('gets a keystore with ipAllowList', async () => {
        const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
        const handle = 'testKey1';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const ipAllowList = ['127.0.0.1/32', '::1/128'];

        const keystore = await helpers.createKeystore(
          {capabilityAgent, ipAllowList});
        let err;
        let result;
        try {
          result = await helpers.getKeystore(
            {id: keystore.id, capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.keys([
          'controller', 'id', 'ipAllowList', 'sequence', 'kmsModule', 'meterId'
        ]);
        result.should.have.property('id');
        result.id.should.equal(keystore.id);
        result.ipAllowList.should.eql(ipAllowList);
      });
      it('returns NotAllowedError for invalid source IP', async () => {
        const secret = 'b07e6b31-d910-438e-9a5f-08d945a5f676';
        const handle = 'testKey1';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const ipAllowList = ['8.8.8.8/32'];

        const keystore = await helpers.createKeystore(
          {capabilityAgent, ipAllowList});
        let err;
        let result;
        try {
          result = await helpers.getKeystore(
            {id: keystore.id, capabilityAgent});
        } catch(e) {
          err = e;
        }
        should.not.exist(result);
        should.exist(err);
        err.status.should.equal(403);
        err.data.type.should.equal('NotAllowedError');
      });
    }); // get keystore config

    describe('update keystore config', () => {
      it('updates a keystore config', async () => {
        const secret = '69ae7dc3-1d6d-4ff9-9cc0-c07b43d2006b';
        const handle = 'testKeyUpdate';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const secret2 = 'ac36ef8e-560b-4f6c-a454-6bfcb4e31a76';
        const handle2 = 'testKeyUpdate2';
        const capabilityAgent2 = await CapabilityAgent.fromSecret(
          {secret: secret2, handle: handle2});

        let err;
        let result;
        let existingConfig;
        try {
          existingConfig = result = await helpers.createKeystore(
            {capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.property('id');
        result.should.have.property('sequence');
        result.sequence.should.equal(0);
        const {id: capabilityAgentId} = capabilityAgent;
        result.should.have.property('controller');
        result.controller.should.equal(capabilityAgentId);

        // this update does not change the `meterId`
        const {id: url} = result;
        const newConfig = {
          // did:key:z6MknP29cPcQ7G76MWmnsuEEdeFya8ij3fXvJcTJYLXadmp9
          controller: capabilityAgent2.id,
          id: url,
          sequence: 1
        };

        const headers = await signCapabilityInvocation({
          url, method: 'post',
          headers: DEFAULT_HEADERS,
          json: newConfig,
          capability: 'urn:zcap:root:' + encodeURIComponent(url),
          invocationSigner: capabilityAgent.getSigner(),
          capabilityAction: 'write'
        });

        err = null;
        result = null;
        try {
          result = await httpClient.post(
            url, {agent, headers, json: newConfig});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result.data);
        result.status.should.equal(200);
        result.data.should.have.keys(['config']);
        const expectedConfig = {
          ...existingConfig,
          ...newConfig
        };
        result.data.config.should.eql(expectedConfig);

        // should fail to retrieve the keystore config now that controller
        // has changed
        err = null;
        result = null;
        try {
          result = await helpers.getKeystore(
            {id: newConfig.id, capabilityAgent});
        } catch(e) {
          err = e;
        }
        should.exist(err);
        should.not.exist(result);
        err.status.should.equal(403);
        err.data.type.should.equal('NotAllowedError');

        // retrieve the keystore config to confirm update was effective
        err = null;
        result = null;
        try {
          result = await helpers.getKeystore(
            {id: newConfig.id, capabilityAgent: capabilityAgent2});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.eql(expectedConfig);
      });
      it('throw operation error when attempting to update "meterId"',
        async () => {
          // TODO: Remove or update this test when the following is fixed

          // https://github.com/digitalbazaar/bedrock-kms-http/blob/main/lib/http.js#L182
          const secret = '69ae7dc3-1d6d-4ff9-9cc0-c07b43d2006b';
          const handle = 'testKeyUpdate';
          const capabilityAgent = await CapabilityAgent.fromSecret(
            {secret, handle});

          let err;
          let existingConfig;
          try {
            existingConfig = await helpers.createKeystore(
              {capabilityAgent});
          } catch(e) {
            err = e;
          }
          assertNoError(err);
          should.exist(existingConfig);
          existingConfig.should.have.property('id');
          existingConfig.should.have.property('sequence');
          existingConfig.sequence.should.equal(0);
          const {id: capabilityAgentId} = capabilityAgent;
          existingConfig.should.have.property('controller');
          existingConfig.controller.should.equal(capabilityAgentId);

          const {id: url} = existingConfig;
          const newConfig = {
            controller: capabilityAgent.id,
            id: url,
            sequence: 1,
            // try updating meterId
            meterId: 'meterId-not-equal-to-meterId-in-existing-config'
          };

          const zcapClient = new ZcapClient({
            agent,
            invocationSigner: capabilityAgent.getSigner(),
            SuiteClass: Ed25519Signature2020
          });
          err = null;
          let result = null;
          try {
            result = await zcapClient.write({url, json: newConfig});
          } catch(e) {
            err = e;
          }
          should.not.exist(result);
          should.exist(err);
          err.status.should.equal(500);
          err.data.type.should.equal('OperationError');
        });
      it('rejects config update for an invalid zcap', async () => {
        const secret = 'd852a72d-013f-4dd6-8ba2-588aaf601b66';
        const handle = 'testKeyUpdate';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const secret2 = '4decd824-50e6-45bf-a79e-41af397f499f';
        const handle2 = 'testKeyUpdate2';
        const capabilityAgent2 = await CapabilityAgent.fromSecret(
          {secret: secret2, handle: handle2});

        let err;
        let result;
        try {
          result = await helpers.createKeystore({capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.property('id');
        result.should.have.property('sequence');
        result.sequence.should.equal(0);
        const {id: capabilityAgentId} = capabilityAgent;
        result.should.have.property('controller');
        result.controller.should.equal(capabilityAgentId);

        const {id: url} = result;
        const newConfig = {
          controller: capabilityAgent2.id,
          id: url,
          sequence: 1
        };

        // the capability invocation here is signed by capabilityAgent2 which
        // is not the controller of the keystore
        const headers = await signCapabilityInvocation({
          url, method: 'post',
          headers: DEFAULT_HEADERS,
          json: newConfig,
          capability: 'urn:zcap:root:' + encodeURIComponent(url),
          invocationSigner: capabilityAgent2.signer,
          capabilityAction: 'write'
        });

        err = null;
        result = null;
        try {
          result = await httpClient.post(
            url, {agent, headers, json: newConfig});
        } catch(e) {
          err = e;
        }
        should.exist(err);
        should.not.exist(result);
        err.status.should.equal(403);
        err.data.type.should.equal('NotAllowedError');
        err.data.cause.message.should.contain(
          'capability controller does not match');
      });

      it('rejects config update with an invalid sequence', async () => {
        const secret = 'a8256be9-beea-4b05-9fc2-7ad4c1a391e4';
        const handle = 'testKeyUpdate';
        const capabilityAgent = await CapabilityAgent.fromSecret(
          {secret, handle});

        const secret2 = 'd2896f13-fed0-4122-b984-326dc29c927a';
        const handle2 = 'testKeyUpdate2';
        const capabilityAgent2 = await CapabilityAgent.fromSecret(
          {secret: secret2, handle: handle2});

        let err;
        let result;
        try {
          result = await helpers.createKeystore({capabilityAgent});
        } catch(e) {
          err = e;
        }
        assertNoError(err);
        should.exist(result);
        result.should.have.property('id');
        result.should.have.property('sequence');
        result.sequence.should.equal(0);
        const {id: capabilityAgentId} = capabilityAgent;
        result.should.have.property('controller');
        result.controller.should.equal(capabilityAgentId);

        const {id: url} = result;
        const newConfig = {
          // did:key:z6MknP29cPcQ7G76MWmnsuEEdeFya8ij3fXvJcTJYLXadmp9
          controller: capabilityAgent2.id,
          id: url,
          // the proper sequence would be 1
          sequence: 10
        };

        const headers = await signCapabilityInvocation({
          url, method: 'post',
          headers: DEFAULT_HEADERS,
          json: newConfig,
          capability: 'urn:zcap:root:' + encodeURIComponent(url),
          invocationSigner: capabilityAgent.getSigner(),
          capabilityAction: 'write'
        });

        err = null;
        result = null;
        try {
          result = await httpClient.post(
            url, {agent, headers, json: newConfig});
        } catch(e) {
          err = e;
        }
        should.exist(err);
        should.not.exist(result);
        err.status.should.equal(409);
        err.data.type.should.equal('InvalidStateError');
        err.data.details.should.have.keys(['id', 'sequence', 'httpStatusCode']);
      });
      describe('updates with ipAllowList', () => {
        it('updates a keystore config with ipAllowList', async () => {
          const secret = 'e44c4869-2fd7-4f7f-a123-addb05ec9c2a';
          const handle = 'testKeyUpdate';
          const capabilityAgent = await CapabilityAgent.fromSecret(
            {secret, handle});

          const secret2 = '82ef7805-21ed-43bb-a604-4ccc7a06eacc';
          const handle2 = 'testKeyUpdate2';
          const capabilityAgent2 = await CapabilityAgent.fromSecret(
            {secret: secret2, handle: handle2});

          const ipAllowList = ['127.0.0.1/32', '::1/128'];

          let err;
          let result;
          let existingConfig;
          try {
            existingConfig = result = await helpers.createKeystore(
              {capabilityAgent, ipAllowList});
          } catch(e) {
            err = e;
          }
          assertNoError(err);
          should.exist(result);
          result.should.have.property('id');
          result.should.have.property('sequence');
          result.sequence.should.equal(0);
          const {id: capabilityAgentId} = capabilityAgent;
          result.should.have.property('controller');
          result.controller.should.equal(capabilityAgentId);

          const {id: url} = result;
          const newConfig = {
            // did:key:z6MknP29cPcQ7G76MWmnsuEEdeFya8ij3fXvJcTJYLXadmp9
            controller: capabilityAgent2.id,
            id: url,
            ipAllowList,
            sequence: 1
          };

          const headers = await signCapabilityInvocation({
            url, method: 'post',
            headers: DEFAULT_HEADERS,
            json: newConfig,
            capability: 'urn:zcap:root:' + encodeURIComponent(url),
            invocationSigner: capabilityAgent.getSigner(),
            capabilityAction: 'write'
          });

          err = null;
          result = null;
          try {
            result = await httpClient.post(
              url, {agent, headers, json: newConfig});
          } catch(e) {
            err = e;
          }
          assertNoError(err);
          should.exist(result.data);
          result.status.should.equal(200);
          result.data.should.have.keys(['config']);
          const expectedConfig = {
            ...existingConfig,
            ...newConfig
          };
          result.data.config.should.eql(expectedConfig);

          // should fail to retrieve the keystore config now that controller
          // has changed
          err = null;
          result = null;
          try {
            result = await helpers.getKeystore(
              {id: newConfig.id, capabilityAgent});
          } catch(e) {
            err = e;
          }
          should.exist(err);
          should.not.exist(result);
          err.status.should.equal(403);
          err.data.type.should.equal('NotAllowedError');

          // retrieve the keystore config to confirm update was effective
          err = null;
          result = null;
          try {
            result = await helpers.getKeystore(
              {id: newConfig.id, capabilityAgent: capabilityAgent2});
          } catch(e) {
            err = e;
          }
          assertNoError(err);
          should.exist(result);
          result.should.eql(expectedConfig);
        });
        it('returns NotAllowedError for invalid source IP', async () => {
          const secret = '481f41a0-af87-407f-b7ec-38f1fbb10d12';
          const handle = 'testKeyUpdate';
          const capabilityAgent = await CapabilityAgent.fromSecret(
            {secret, handle});

          const secret2 = 'ddbbbc38-eb27-4238-8b84-382ada29b8c0';
          const handle2 = 'testKeyUpdate2';
          const capabilityAgent2 = await CapabilityAgent.fromSecret(
            {secret: secret2, handle: handle2});

          const ipAllowList = ['8.8.8.8/32'];

          let err;
          let result;
          try {
            result = await helpers.createKeystore(
              {capabilityAgent, ipAllowList});
          } catch(e) {
            err = e;
          }
          assertNoError(err);
          should.exist(result);
          result.should.have.property('id');
          result.should.have.property('sequence');
          result.sequence.should.equal(0);
          const {id: capabilityAgentId} = capabilityAgent;
          result.should.have.property('controller');
          result.controller.should.equal(capabilityAgentId);

          const {id: url} = result;
          const newConfig = {
            // did:key:z6MknP29cPcQ7G76MWmnsuEEdeFya8ij3fXvJcTJYLXadmp9
            controller: capabilityAgent2.id,
            id: url,
            ipAllowList,
            sequence: 1
          };

          const headers = await signCapabilityInvocation({
            url, method: 'post',
            headers: DEFAULT_HEADERS,
            json: newConfig,
            capability: 'urn:zcap:root:' + encodeURIComponent(url),
            invocationSigner: capabilityAgent.getSigner(),
            capabilityAction: 'write'
          });

          err = null;
          result = null;
          try {
            result = await httpClient.post(
              url, {agent, headers, json: newConfig});
          } catch(e) {
            err = e;
          }
          should.not.exist(result);
          should.exist(err);
          err.status.should.equal(403);
          err.data.type.should.equal('NotAllowedError');
        });
      }); // updates with ipAllowList
    }); // end update keystore config
  });
});
