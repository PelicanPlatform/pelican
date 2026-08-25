import React, { useMemo } from 'react';
import { Alert, Box } from '@mui/material';

import {
  AuthorizationTemplate,
  AuthorizationTemplateForm,
  BooleanField,
  CustomRegistrationField,
  CustomRegistrationFieldForm,
  Duration,
  DurationField,
  Export,
  ExportForm,
  ExternalIssuerConfig,
  ExternalIssuerForm,
  GeoIPOverride,
  GeoIPOverrideForm,
  Institution,
  InstitutionForm,
  IntegerField,
  IPMapping,
  IPMappingForm,
  ObjectField,
  OIDCAuthenticationRequirement,
  OIDCAuthenticationRequirementForm,
  ParameterInputProps,
  PolicyDefinition,
  PolicyDefinitionForm,
  TieringTarget,
  TieringTargetForm,
  StorageDir,
  StorageDirForm,
  StringField,
  StringSliceField,
} from '@/components/configuration';
import { LoadingField } from '@/components/configuration/Fields/LoadingField';
import { mixesColdAndOrdinary } from '@/components/configuration/Fields/ObjectField/TieringTargetForm';

const Field = ({
  onChange,
  value,
  name,
  focused,
  ...props
}: ParameterInputProps) => {
  const handleChange = useMemo(() => {
    return <T,>(value: T) => {
      return onChange({ [name]: value });
    };
  }, [name, onChange]);

  // If the value is undefined then return loading field
  if (value === undefined) {
    return <LoadingField name={name} />;
  }

  // Otherwise use the field that corresponds to the identified type
  switch (props.type) {
    case 'bool':
      return (
        <BooleanField
          focused={focused}
          onChange={handleChange<boolean>}
          name={name}
          value={value as boolean}
        />
      );
    case 'duration':
      return (
        <DurationField
          focused={focused}
          onChange={handleChange<Duration>}
          name={name}
          value={value as number}
        />
      );
    case 'stringSlice':
      return (
        <StringSliceField
          focused={focused}
          onChange={handleChange<string[]>}
          name={name}
          value={value as string[]}
        />
      );
    case 'string':
      return (
        <StringField
          focused={focused}
          onChange={handleChange<string>}
          name={name}
          value={value as string}
        />
      );
    case 'filename':
      return (
        <StringField
          focused={focused}
          onChange={handleChange<string>}
          name={name}
          value={value as string}
        />
      );
    case 'url':
      return (
        <StringField
          focused={focused}
          onChange={handleChange<string>}
          name={name}
          value={value as string}
        />
      );
    case 'int':
      return (
        <IntegerField
          focused={focused}
          onChange={handleChange<number>}
          name={name}
          value={value as number}
        />
      );
    case 'byterate':
      return (
        <StringField
          focused={focused}
          onChange={handleChange<string>}
          name={name}
          value={value as string}
        />
      );
    case 'object':
      switch (name.split('.').slice(-1)[0]) {
        case 'Institutions':
          return (
            <ObjectField<Institution>
              onChange={handleChange<Institution[]>}
              name={name}
              value={value as Institution[]}
              Form={InstitutionForm}
              keyGetter={(v) => v.name}
            />
          );
        case 'GeoIPOverrides':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<GeoIPOverride[]>}
              name={name}
              value={value as GeoIPOverride[]}
              Form={GeoIPOverrideForm}
              keyGetter={(v) => v.ip}
            />
          );
        case 'OIDCAuthenticationRequirements':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<OIDCAuthenticationRequirement[]>}
              name={name}
              value={value as OIDCAuthenticationRequirement[]}
              Form={OIDCAuthenticationRequirementForm}
              keyGetter={(v) => v.value + v.claim}
            />
          );
        case 'AuthorizationTemplates':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<AuthorizationTemplate[]>}
              name={name}
              value={value as AuthorizationTemplate[]}
              Form={AuthorizationTemplateForm}
              keyGetter={(v) => v.prefix}
            />
          );
        case 'IPMapping':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<IPMapping[]>}
              name={name}
              value={value as IPMapping[]}
              Form={IPMappingForm}
              keyGetter={(v) => ('all' in v ? v.all : v.source)}
            />
          );
        case 'CustomRegistrationFields':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<CustomRegistrationField[]>}
              name={name}
              value={value as CustomRegistrationField[]}
              Form={CustomRegistrationFieldForm}
              keyGetter={(v) => v.name}
            />
          );
        case 'Exports':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<Export[]>}
              name={name}
              value={value as Export[]}
              Form={ExportForm}
              keyGetter={(v) => v.federationprefix}
            />
          );
        case 'ExternalIssuers':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<ExternalIssuerConfig[]>}
              name={name}
              value={value as ExternalIssuerConfig[]}
              Form={ExternalIssuerForm}
              keyGetter={(v) => v.name}
            />
          );
        case 'PolicyDefinitions':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<PolicyDefinition[]>}
              name={name}
              value={value as PolicyDefinition[]}
              Form={PolicyDefinitionForm}
              keyGetter={(v) => v.policyname}
            />
          );
        // Origin.PStoreStorageDirs takes the same shape as
        // LocalCache.StorageDirs, so it reuses the same form.
        case 'PStoreStorageDirs':
        case 'StorageDirs':
          return (
            <ObjectField
              focused={focused}
              onChange={handleChange<StorageDir[]>}
              name={name}
              value={value as StorageDir[]}
              Form={StorageDirForm}
              keyGetter={(v) => v.path}
            />
          );
        case 'TieringTargets':
          return (
            <Box>
              <ObjectField
                focused={focused}
                onChange={handleChange<TieringTarget[]>}
                name={name}
                value={value as TieringTarget[]}
                Form={TieringTargetForm}
                keyGetter={(v) =>
                  v.providerurl || v.serviceurl + '/' + v.bucket
                }
              />
              {mixesColdAndOrdinary((value as TieringTarget[]) || []) && (
                <Alert severity={'error'} sx={{ mt: 1 }}>
                  Either every tiering target is Cold or none is; the cache will
                  not start with a mix.
                </Alert>
              )}
            </Box>
          );
        default:
          console.error('Unknown type: ' + props.type);
      }
      break;

    default:
      console.error('Unknown type: ' + props.type);
  }
};

export default Field;
