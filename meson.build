# SPDX-License-Identifier: BSD-3-Clause
project('scan_prefilter', 'c', version: '6.1', license: 'BSD-3-Clause', meson_version: '>= 0.60',
        default_options: ['c_std=c11', 'warning_level=2', 'buildtype=release'])
add_project_arguments('-D_GNU_SOURCE', '-DALLOW_EXPERIMENTAL_API', language: 'c')
deps = [dependency('libdpdk', version: '>= 23.11'), meson.get_compiler('c').find_library('m')]
executable('scan_prefilter', files('src/classify.c', 'src/datapath.c', 'src/control.c', 'src/main.c'),
           dependencies: deps, install: true)
t = executable('test_prefilter', files('src/classify.c', 'tests/test_prefilter.c'),
               include_directories: include_directories('src'), dependencies: deps)
test('classifier', t, args: ['--no-huge', '--no-pci', '-m', '512', '-l', '0', '--log-level=lib.eal:error'])
