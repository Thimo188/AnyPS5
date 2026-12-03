foreach(mode sync async pending)
    add_test(NAME agc_driver_failed_shader_preparation_${mode} COMMAND agc_driver_failed_shader_preparation_tests ${mode})
    set_tests_properties(agc_driver_failed_shader_preparation_${mode} PROPERTIES
            ENVIRONMENT "ANYPS5_NO_SHADER_CACHE=1;APS5_DUMP_PREPARE_INPUTS=1;APS5_PREBUILD_THREADS=1;APS5_ASYNC_DISPATCH_WAIT_MS=0"
            TIMEOUT 30 SKIP_RETURN_CODE 77 WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    if(WIN32)
        set_tests_properties(agc_driver_failed_shader_preparation_${mode} PROPERTIES ENVIRONMENT_MODIFICATION
                "PATH=path_list_prepend:$<TARGET_FILE_DIR:libc>")
    endif()
endforeach()
