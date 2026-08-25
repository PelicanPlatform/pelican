import React, { useCallback } from 'react';
import { Box, Button } from '@mui/material';

import {
  BooleanField,
  ExternalIssuerConfig,
  ExternalIssuerGroupMapping,
  ExternalIssuerRequiredClaim,
  FormProps,
  IntegerField,
  ObjectField,
  SelectField,
  StringField,
  StringSliceField,
} from '@/components/configuration';

// The server reads each entry with unknown keys refused, and several settings
// default to something other than their zero value (AutoEnroll, Enabled and
// IncludeLocalGroups default to true; GroupPrefix defaults to "<Name>:").  So
// the form writes only what the admin set: a cleared string, list or number is
// left out, and so is a switch the admin never touched.
const withoutUnset = (x: ExternalIssuerConfig): ExternalIssuerConfig => {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(x)) {
    if (v === undefined || v === '' || v === 0) continue;
    if (Array.isArray(v) && v.length === 0) continue;
    out[k] = v;
  }
  return out as unknown as ExternalIssuerConfig;
};

// The server refuses an issuer with no audience to require unless
// AllowAnyAudience says so.
const verifyForm = (x: ExternalIssuerConfig) =>
  !!x.name &&
  !!x.issuerurl &&
  ((x.requiredaudiences?.length ?? 0) > 0 || x.allowanyaudience === true);

const RequiredClaimForm = ({
  onSubmit,
  value,
}: FormProps<ExternalIssuerRequiredClaim>) => {
  const [claim, setClaim] = React.useState<ExternalIssuerRequiredClaim>(
    value || { claim: '', value: '' }
  );
  const submitHandler = useCallback(() => {
    if (claim.claim === '' || claim.value === '') {
      return;
    }
    onSubmit(claim);
  }, [claim, onSubmit]);
  return (
    <>
      <Box my={2}>
        <StringField
          name={'Claim'}
          onChange={(e) => setClaim({ ...claim, claim: e })}
          value={claim.claim}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'Value'}
          onChange={(e) => setClaim({ ...claim, value: e })}
          value={claim.value}
        />
      </Box>
      <Button type={'submit'} onClick={submitHandler}>
        Submit
      </Button>
    </>
  );
};

const GroupMappingForm = ({
  onSubmit,
  value,
}: FormProps<ExternalIssuerGroupMapping>) => {
  const [mapping, setMapping] = React.useState<ExternalIssuerGroupMapping>(
    value || { external: '', local: '' }
  );
  const submitHandler = useCallback(() => {
    if (mapping.external === '' || mapping.local === '') {
      return;
    }
    onSubmit(mapping);
  }, [mapping, onSubmit]);
  return (
    <>
      <Box my={2}>
        <StringField
          name={'External'}
          onChange={(e) => setMapping({ ...mapping, external: e })}
          value={mapping.external}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'Local'}
          onChange={(e) => setMapping({ ...mapping, local: e })}
          value={mapping.local}
        />
      </Box>
      <Button type={'submit'} onClick={submitHandler}>
        Submit
      </Button>
    </>
  );
};

const ExternalIssuerForm = ({
  onSubmit,
  value,
}: FormProps<ExternalIssuerConfig>) => {
  const [issuer, setIssuer] = React.useState<ExternalIssuerConfig>(
    value || { name: '', issuerurl: '' }
  );
  const set = (patch: Partial<ExternalIssuerConfig>) =>
    setIssuer({ ...issuer, ...patch });

  const submitHandler = useCallback(() => {
    if (!verifyForm(issuer)) {
      return;
    }
    onSubmit(withoutUnset(issuer));
  }, [issuer, onSubmit]);

  return (
    <>
      <Box my={2}>
        <StringField
          name={'Name'}
          onChange={(e) => set({ name: e })}
          value={issuer.name}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'IssuerURL'}
          onChange={(e) => set({ issuerurl: e })}
          value={issuer.issuerurl}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'JWKSURL'}
          onChange={(e) => set({ jwksurl: e })}
          value={issuer.jwksurl ?? ''}
        />
      </Box>
      <Box mb={2}>
        <BooleanField
          name={'Enabled'}
          onChange={(e) => set({ enabled: e })}
          value={issuer.enabled ?? true}
        />
      </Box>
      <Box mb={2}>
        <StringSliceField
          name={'RequiredAudiences'}
          onChange={(e) => set({ requiredaudiences: e })}
          value={issuer.requiredaudiences ?? []}
        />
      </Box>
      <Box mb={2}>
        <BooleanField
          name={'AllowAnyAudience'}
          onChange={(e) => set({ allowanyaudience: e })}
          value={issuer.allowanyaudience ?? false}
        />
      </Box>
      <Box mb={2}>
        <StringSliceField
          name={'RequiredScopes'}
          onChange={(e) => set({ requiredscopes: e })}
          value={issuer.requiredscopes ?? []}
        />
      </Box>
      <Box mb={2}>
        <ObjectField
          name={'RequiredClaims'}
          onChange={(e) => set({ requiredclaims: e })}
          value={issuer.requiredclaims ?? null}
          Form={RequiredClaimForm}
          keyGetter={(v) => v.claim}
        />
      </Box>
      <Box mb={2}>
        <StringSliceField
          name={'AllowedAlgorithms'}
          onChange={(e) => set({ allowedalgorithms: e })}
          value={issuer.allowedalgorithms ?? []}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'SubjectClaim'}
          onChange={(e) => set({ subjectclaim: e })}
          value={issuer.subjectclaim ?? ''}
        />
      </Box>
      <Box mb={2}>
        <StringSliceField
          name={'UsernameClaims'}
          onChange={(e) => set({ usernameclaims: e })}
          value={issuer.usernameclaims ?? []}
        />
      </Box>
      <Box mb={2}>
        <StringField
          name={'UsernamePrefix'}
          onChange={(e) => set({ usernameprefix: e })}
          value={issuer.usernameprefix ?? ''}
        />
      </Box>
      <Box mb={2}>
        <BooleanField
          name={'AutoEnroll'}
          onChange={(e) => set({ autoenroll: e })}
          value={issuer.autoenroll ?? true}
        />
      </Box>
      <Box mb={2}>
        <SelectField
          name={'GroupMode'}
          onChange={(e) => set({ groupmode: e })}
          value={issuer.groupmode ?? 'claim'}
          possibleValues={['claim', 'mapped', 'ignore']}
        />
      </Box>
      {(issuer.groupmode ?? 'claim') === 'claim' && (
        <>
          <Box mb={2}>
            <StringField
              name={'GroupClaim'}
              onChange={(e) => set({ groupclaim: e })}
              value={issuer.groupclaim ?? ''}
            />
          </Box>
          <Box mb={2}>
            <StringSliceField
              name={'GroupAllowPatterns'}
              onChange={(e) => set({ groupallowpatterns: e })}
              value={issuer.groupallowpatterns ?? []}
            />
          </Box>
          <Box mb={2}>
            <StringField
              name={'GroupPrefix'}
              onChange={(e) => set({ groupprefix: e })}
              value={issuer.groupprefix ?? ''}
            />
          </Box>
          <Box mb={2}>
            <BooleanField
              name={'AllowFlatGroups'}
              onChange={(e) => set({ allowflatgroups: e })}
              value={issuer.allowflatgroups ?? false}
            />
          </Box>
        </>
      )}
      {issuer.groupmode === 'mapped' && (
        <>
          <Box mb={2}>
            <StringField
              name={'GroupClaim'}
              onChange={(e) => set({ groupclaim: e })}
              value={issuer.groupclaim ?? ''}
            />
          </Box>
          <Box mb={2}>
            <ObjectField
              name={'GroupMappings'}
              onChange={(e) => set({ groupmappings: e })}
              value={issuer.groupmappings ?? null}
              Form={GroupMappingForm}
              keyGetter={(v) => v.external}
            />
          </Box>
        </>
      )}
      <Box mb={2}>
        <BooleanField
          name={'IncludeLocalGroups'}
          onChange={(e) => set({ includelocalgroups: e })}
          value={issuer.includelocalgroups ?? true}
        />
      </Box>
      <Box mb={2}>
        <BooleanField
          name={'AllowRefresh'}
          onChange={(e) => set({ allowrefresh: e })}
          value={issuer.allowrefresh ?? false}
        />
      </Box>
      <Box mb={2}>
        <IntegerField
          name={'MaxTokenLifetimeSeconds'}
          onChange={(e) => set({ maxtokenlifetimeseconds: e })}
          value={issuer.maxtokenlifetimeseconds ?? 0}
        />
      </Box>
      <Button type={'submit'} onClick={submitHandler}>
        Submit
      </Button>
    </>
  );
};

export default ExternalIssuerForm;
