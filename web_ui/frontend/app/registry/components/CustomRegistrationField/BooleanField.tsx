import { FormControl, InputLabel, MenuItem, Select } from '@mui/material';
import React, { useId, useMemo } from 'react';

import FormHelperText from '@mui/material/FormHelperText';
import type { BaseCustomRegistrationFieldProps } from './index';

const BooleanField = ({
  onChange,
  displayed_name,
  name,
  required,
  description,
  value,
  disabled,
}: BaseCustomRegistrationFieldProps<boolean>) => {
  const id = useId();
  const labelId = useMemo(() => `${id}-label`, [id]);

  return (
    <FormControl fullWidth size={'small'} disabled={disabled}>
      <InputLabel id={labelId}>{displayed_name}</InputLabel>
      <Select
        size='small'
        labelId={labelId}
        id={id}
        label={displayed_name}
        name={name}
        required={required}
        value={value == undefined ? '' : value.toString()}
        onChange={(e) => onChange(e.target.value === 'true')}
      >
        <MenuItem value={'true'}>True</MenuItem>
        <MenuItem value={'false'}>False</MenuItem>
      </Select>
      {description && <FormHelperText>{description}</FormHelperText>}
    </FormControl>
  );
};

export default BooleanField;
export { BooleanField };
