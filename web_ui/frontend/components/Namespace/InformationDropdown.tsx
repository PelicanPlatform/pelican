import { Box } from '@mui/material';
import React from 'react';
import { Dropdown, InformationSpan } from '@/components';
import { getStatusDisplayName } from '@/components/Namespace';
import { formatUserPill } from '@/components/UserPill';
import { RegistryNamespace } from '@/index';
import { UserCard } from '@/types';

interface InformationDropdownProps {
  namespace: RegistryNamespace;
  transition: boolean;
}

const InformationDropdown = ({
  namespace,
  transition,
}: InformationDropdownProps) => {
  const adminMetadata = namespace.admin_metadata;
  // The registry sends the owner's and approver's cards only to the owner
  // and registry admins, so each row appears exactly when its card does
  const userRow = (name: string, card: UserCard | undefined) =>
    card ? [{ name, value: formatUserPill(card).primary }] : [];
  const approvedAt =
    adminMetadata.approved_at == '0001-01-01T00:00:00Z'
      ? ''
      : new Date(Date.parse(adminMetadata.approved_at)).toLocaleString();

  const information = [
    ...userRow('Owner', namespace.owner_user),
    { name: 'Description', value: adminMetadata.description },
    { name: 'Site Name', value: adminMetadata.site_name },
    { name: 'Institution', value: adminMetadata.institution },
    {
      name: 'Security Contact User ID',
      value: adminMetadata.security_contact_user_id,
    },
    { name: 'Status', value: getStatusDisplayName(adminMetadata.status) },
    ...userRow('Approved By', namespace.approver_user),
    { name: 'Approved At', value: approvedAt },
    {
      name: 'Created At',
      value: new Date(Date.parse(adminMetadata.created_at)).toLocaleString(),
    },
    {
      name: 'Updated At',
      value: new Date(Date.parse(adminMetadata.updated_at)).toLocaleString(),
    },
  ];

  return (
    <Dropdown transition={transition}>
      <Box>
        {information.map((info) => (
          <InformationSpan key={info.name} {...info} />
        ))}
      </Box>
    </Dropdown>
  );
};

export default InformationDropdown;
