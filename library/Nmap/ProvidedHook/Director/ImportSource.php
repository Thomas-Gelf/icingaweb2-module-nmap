<?php

namespace Icinga\Module\Nmap\ProvidedHook\Director;

use Icinga\Module\Director\Hook\ImportSourceHook;
use Icinga\Module\Director\Web\Form\QuickForm;

class ImportSource extends ImportSourceHook
{
    protected $db;

    public function fetchData()
    {
        $range = $this->getSetting('subnet');
        $requireHost = $this->getSetting('require_hostname', 'y');

        $importPorts = $this->getSetting('import_ports', 'n');
        $flags = $importPorts === 'y' ? '' : '-sn ';
        $cmd = sprintf("/usr/bin/nmap %s-oG - %s", $flags, escapeshellarg($range));
        $hosts = [];
        $output = `$cmd`;

        foreach (preg_split('/\n/', $output) as $line) {
            if (preg_match('/^Host:\s+([\d.]+)\s+\(([^)]*)\)\s+Status:\s+Up\b/', $line, $m)) {
                $ip   = $m[1];
                $host = $m[2] !== '' ? $m[2] : null;
                if ($requireHost === 'y' && $host === null) {
                    continue;
                }
                $hosts[$ip] = ['host' => $host ?? $ip, 'tcp' => null];
            } elseif ($importPorts === 'y'
                && preg_match('/^Host:\s+([\d.]+)\s+\([^)]*\)\s+Ports:\s+([^\t\n]+)/', $line, $m)
                && isset($hosts[$m[1]])
            ) {
                $tcp = [];
                foreach (preg_split('/,\s*/', $m[2]) as $entry) {
                    $parts = explode('/', $entry);
                    if (isset($parts[1], $parts[2]) && $parts[1] === 'open' && $parts[2] === 'tcp') {
                        $tcp[] = (int) $parts[0];
                    }
                }
                $hosts[$m[1]]['tcp'] = $tcp ?: null;
            }
        }

        $result = [];
        foreach ($hosts as $ip => $data) {
            $result[] = (object)[
                'ip'        => $ip,
                'mac'       => null,
                'host'      => $data['host'],
                'tcp_ports' => $data['tcp'],
            ];
        }
        return $result;
    }

    public function listColumns()
    {
        return ['ip', 'host' /*, 'mac' */, 'tcp_ports'];
    }

    public static function addSettingsFormFields(QuickForm $form)
    {
        $form->addElement('text', 'subnet', [
            'label'       => $form->translate('Subnet'),
            'description' => $form->translate('CIDR notation: 192.0.2.0/24'),
            'required'    => true,
        ]);
        $form->addElement('select', 'import_ports', [
            'label'        => $form->translate('Import ports'),
            'description'  => $form->translate('Run a full port scan and import open ports (omits -sn)'),
            'required'     => true,
            'value'        => 'n',
            'multiOptions' => [
                'n' => $form->translate('No'),
                'y' => $form->translate('Yes'),
            ],
        ]);
        $form->addElement('select', 'require_hostname', [
            'label'    => $form->translate('Require DNS hostname'),
            'description' => $form->translate('When required, import skips non-resolvable hosts'),
            'required' => true,
            'value'    => 'y',
            'multiOptions' => [
                'y' => $form->translate('Yes'),
                'n' => $form->translate('No'),
            ],
        ]);

        return $form;
    }
}
